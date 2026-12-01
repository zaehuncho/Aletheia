//! Behavior comparison between lifted code and a reference (T12 sections 4.6
//! and 4.12 step 5; master-plan contracts C4, C6, and D20).
//!
//! [`compare`] runs one [`OraclePlan`] through two [`Oracle`]s, a subject
//! (normally the lifted IR) and a reference (the original behavior), and
//! returns a [`BehaviorReport`]: agreement counts, stops that pair by class,
//! the first divergence with both observations, and one claim from the
//! suite's single vocabulary, the shared [`Validation`] (contract C4). T12
//! adds no claim label of its own. Agreement is `Tested`, or `Observed` when
//! either side ran sample code natively; a divergence is `Rejected` with the
//! counterexample [`Input`] and the shared [`Divergence`]; a run that compared
//! no returns is `Inconclusive`.
//!
//! T12 owns the [`Oracle`] trait (contracts C6 and D20). It is kept small:
//! one input in, one [`Observation`] out, so both sides of a comparison are
//! oracles. T12's oracles are [`FixtureOracle`] here and, in later milestones,
//! `ImageOracle` and `TraceOracle`. T17 implements `NativeFixtureOracle`,
//! `IrOracle`, and `GuestOracle` on the same trait and adds no third one. The
//! spec's `compare(lifted: &LiftedFunction, …)` form arrives with
//! `LiftedFunction` (T12-M1): it builds the subject oracle from the lifted IR
//! and its state binding, then calls this function.
//!
//! [`OraclePlan`] is this module's input plan: per-field edge values first,
//! then values drawn from a seeded 32-bit LCG. [`FixtureOracle::plan`]
//! reproduces the generator of the `fixture_vm` tests exactly. It is not
//! T03's `InputPlan` and adopts that type when T03-P2a lands. Its inputs are
//! T03's shared [`Input`] type, so a counterexample can be replayed by any IR
//! consumer.
//!
//! Plans, oracles, and the code they run are untrusted. A plan is validated
//! against fixed caps before any input is generated, inputs are generated
//! one at a time, the run is bounded by [`CompareLimits`], every oracle error
//! or malformed observation stops the comparison with a typed [`Diagnostic`],
//! strings taken from oracles are truncated, and only the first divergence
//! keeps its observations.
//!
//! Not done yet, and stated in every report through these rules:
//! - Stop addresses are compared as given, so both oracles must report them
//!   in one address space. That holds for ALVM's identity lowering (IR VA =
//!   bytecode offset); `Provenance` translation arrives with T12-M1.
//! - No coverage is measured: the claim's [`Coverage`] is all zeros, meaning
//!   not measured, and `first_vinsn` is `None`, until an oracle runs on the
//!   evaluator's step observer (below; contract C2; T12-M8).
//! - Step counts are reported, never compared: a lifted function and the
//!   interpreter it replaces take different numbers of steps.
//!
//! ## Evaluator hooks T12 needs (contract C2, T03-P2b)
//!
//! T12 does not edit `ir/evaluate.rs`. This is the hook surface T12 asks the
//! evaluator's owner (T03-P2b, per master plan C2 and D2) to provide and keep,
//! so that T12-M5's native handler cross-check and T12-M8's `ImageOracle` and
//! IR oracle can run one handler, dispatch to dispatch, or a threaded
//! interpreter. Every item is `pub(crate)` and reachable from `crate::devirt`.
//!
//! 1. **Strict constructor.** A `Machine` in which reading a register or a
//!    memory byte that the input never set fails with
//!    `EvalError::UninitializedRegister` or `EvalError::UninitializedMemory`
//!    instead of reading zero, so a lifted-IR oracle names a missing live-in.
//! 2. **Stop-set run.** Start at any VA of the function, not only `entry_va`
//!    (a handler starts mid-function), with no caller frame required. Stop
//!    without an error, and without executing the stopping instruction:
//!    - on arriving at any VA in a caller-given set;
//!    - at an unresolved indirect transfer: `jmp reg`, `jmp [mem]`, a `call`
//!      through a register or memory, and `push reg; ret` or any other `ret`
//!      that is not the modeled frame's own return, reporting the computed
//!      destination when it can be read;
//!    - on returning through the modeled frame, when there is one.
//!
//!    The result carries the machine, the step count, the VA it stopped at,
//!    the stop kind (reached a set VA; unresolved indirect transfer with its
//!    destination, if known; returned; stopped by the observer), the branch
//!    outcomes in execution order, and the return address when a return was
//!    reached.
//! 3. **Step observer.** A callback run after each executed instruction, whose
//!    `Break` stops the run with the observer stop kind:
//!
//!    ```text
//!    &mut dyn for<'m> FnMut(StepEvent<'m>) -> ControlFlow<()>
//!    StepEvent<'m> { step: u32 /* one-based */, source: Source, machine: &'m Machine }
//!    ```
//!
//!    T12 uses it to map the subject's VAs through `Provenance` to the first
//!    diverging virtual instruction (`first_vinsn`), to fill
//!    `Coverage.instructions`, and to step a subject and a reference in
//!    lockstep.
//! 4. **Public trace fields.** The branch outcomes and the return address
//!    stay public on the run result and on `Execution`, for
//!    `Coverage.branch_directions` and `End::Returned.return_address`.
//!
//! At the time of writing, the working tree's `ir/evaluate.rs` has this shape
//! as `Machine::strict()`, `Machine::run_with_hooks(function, max_steps,
//! RunOptions { start_va, stop_vas, stop_on_indirect, .. }, observer, cancel)
//! -> Result<RunOutcome, EvalError>`, `StepEvent`, `StepObserver`, and
//! `StopKind::{Returned, ReachedVa, Indirect { target }, Observer, ..}`; the
//! list above is the contract T12 holds it to. This module does not call it
//! yet: [`FixtureOracle`] runs `fixture_vm`'s own interpreter and
//! `run_lifted`, which expose neither branch outcomes nor a return address.

use crate::cancellation::Cancellation;
use crate::fixture_vm;
use crate::ir::deobf::{
    BudgetKind, Coverage, Divergence, FlagName, InconclusiveReason, Input, InputOrigin,
    MemoryInput, Observable, ObservedValue, RegisterInput, Validation,
};
use crate::ir::evaluate::{self, EvalError};
use crate::ir::{self, Gpr, Width};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Inputs one comparison runs by default (spec section 4.8).
pub const DEFAULT_MAX_INPUTS: u32 = 256;
/// Hard cap on inputs per plan and per comparison.
pub const HARD_MAX_INPUTS: u32 = 4_096;
/// Hard cap on the steps one oracle run may take: the evaluator's own cap.
pub const HARD_MAX_STEPS: u32 = evaluate::MAX_STEPS;
/// Fields one plan input may set.
pub const MAX_FIELDS: usize = 64;
/// Values one plan run observes.
pub const MAX_PROBES: usize = 64;
/// Edge values one field may list.
pub const MAX_EDGES: usize = HARD_MAX_INPUTS as usize;
/// Longest oracle name or place kept in a report, in bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// Longest oracle message kept in a report, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 256;

/// LCG multiplier and increment (Numerical Recipes), as in the `fixture_vm`
/// tests.
const LCG_MULTIPLIER: u32 = 1_664_525;
const LCG_INCREMENT: u32 = 1_013_904_223;

/// Seed of the `fixture_vm` equivalence test, used by [`FixtureOracle::plan`].
pub const FIXTURE_SEED: u32 = 0x6e4c_016d;
/// Address of fixture slot 0 in the lifted model. It mirrors the private
/// `SLOT_BASE` of [`crate::fixture_vm`] (spec section 2), which lifts slot `i`
/// to the 32-bit cell at `FIXTURE_SLOT_BASE + 4 * i`.
pub const FIXTURE_SLOT_BASE: u64 = 0x10000;
/// Memory slots of the fixture VM.
pub const FIXTURE_SLOTS: usize = 4;
const FIXTURE_SLOT_BYTES: usize = 4 * FIXTURE_SLOTS;

/// A register or memory cell of the state an input sets or a probe reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateCell {
    /// The whole 64-bit register; narrower values are zero-extended.
    Register { register: Gpr },
    /// Little-endian memory starting at `va`.
    Memory { va: u64 },
}

/// One value the oracles report after a run that returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub cell: StateCell,
    /// The low `width` bits of the register, or `width` bytes of memory.
    pub width: Width,
}

impl Probe {
    /// The shared observable this probe reports, for [`Divergence`].
    pub const fn observable(&self) -> Observable {
        match self.cell {
            StateCell::Register { register } => Observable::Register { register },
            StateCell::Memory { va } => Observable::Memory { va },
        }
    }
}

/// How inputs after a field's edge values choose its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Draw {
    /// The same value for every input. It must fit the field's width.
    Constant { value: u64 },
    /// The input's index, reduced modulo `modulo` when one is given.
    Index {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modulo: Option<u64>,
    },
    /// The input's 32-bit LCG state rotated left by `rotate_left` (below 32),
    /// zero-extended, xored with `xor`, and truncated to the field's width.
    /// `xor` must fit the width.
    Lcg { rotate_left: u32, xor: u64 },
}

impl Draw {
    fn value(self, state: u32, index: u32) -> u64 {
        match self {
            Self::Constant { value } => value,
            Self::Index { modulo: None } => u64::from(index),
            // `validate` refuses a zero modulus.
            Self::Index {
                modulo: Some(modulo),
            } => u64::from(index) % modulo.max(1),
            Self::Lcg { rotate_left, xor } => u64::from(state.rotate_left(rotate_left)) ^ xor,
        }
    }
}

/// One cell every plan input sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputField {
    pub cell: StateCell,
    pub width: Width,
    /// Values for inputs 0, 1, 2, and so on. Each must fit `width`. Inputs
    /// past the end of this list use `draw`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<u64>,
    pub draw: Draw,
}

/// T12's input plan (contract C6): edge values, then a seeded LCG.
///
/// Input `i` advances the LCG state once (`state = state * 1664525 +
/// 1013904223`, wrapping, starting from `seed`) and then sets each field to
/// its `i`th edge value, or to its draw from the advanced state. An input
/// that takes any edge value has origin `Boundary`; the rest are `Seeded`.
/// The same plan always yields the same inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OraclePlan {
    pub seed: u32,
    /// Inputs to generate, 1 to [`HARD_MAX_INPUTS`].
    pub inputs: u32,
    /// Cells each input sets, in this order. State not listed keeps the
    /// oracle's documented default.
    pub fields: Vec<InputField>,
    /// Values compared after a return, in this order; 1 to [`MAX_PROBES`].
    pub probes: Vec<Probe>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("a plan runs 1 to {HARD_MAX_INPUTS} inputs, not {0}")]
    Inputs(u32),
    #[error("a plan sets at most {MAX_FIELDS} fields, not {0}")]
    Fields(usize),
    #[error("a plan observes 1 to {MAX_PROBES} probes, not {0}")]
    Probes(usize),
    #[error("field {field} lists {count} edge values; the limit is {MAX_EDGES}")]
    Edges { field: usize, count: usize },
    #[error("field {field} uses value {value:#x}, wider than its {width:?} width")]
    ValueTooWide {
        field: usize,
        value: u64,
        width: Width,
    },
    #[error("field {field} rotates its LCG draw by {rotate_left}; rotations are below 32")]
    Rotation { field: usize, rotate_left: u32 },
    #[error("field {field} reduces its index modulo zero")]
    ZeroModulus { field: usize },
    #[error("field {field} sets the same register or overlapping memory as field {other}")]
    Overlap { field: usize, other: usize },
    #[error("field {field} runs past the end of the address space")]
    FieldAddress { field: usize },
    #[error("probe {probe} runs past the end of the address space")]
    ProbeAddress { probe: usize },
}

impl OraclePlan {
    /// Checks every cap and value before any input is generated.
    pub fn validate(&self) -> Result<(), PlanError> {
        if self.inputs == 0 || self.inputs > HARD_MAX_INPUTS {
            return Err(PlanError::Inputs(self.inputs));
        }
        if self.fields.len() > MAX_FIELDS {
            return Err(PlanError::Fields(self.fields.len()));
        }
        if self.probes.is_empty() || self.probes.len() > MAX_PROBES {
            return Err(PlanError::Probes(self.probes.len()));
        }
        for (field, entry) in self.fields.iter().enumerate() {
            if entry.edges.len() > MAX_EDGES {
                return Err(PlanError::Edges {
                    field,
                    count: entry.edges.len(),
                });
            }
            let width = entry.width;
            let too_wide = |value: u64| value & !width.mask() != 0;
            let wide = match entry.draw {
                Draw::Constant { value } => Some(value).filter(|&value| too_wide(value)),
                Draw::Index { modulo: Some(0) } => return Err(PlanError::ZeroModulus { field }),
                Draw::Index { .. } => None,
                Draw::Lcg { rotate_left, .. } if rotate_left >= 32 => {
                    return Err(PlanError::Rotation { field, rotate_left });
                }
                Draw::Lcg { xor, .. } => Some(xor).filter(|&xor| too_wide(xor)),
            };
            if let Some(value) = entry
                .edges
                .iter()
                .copied()
                .find(|&value| too_wide(value))
                .or(wide)
            {
                return Err(PlanError::ValueTooWide {
                    field,
                    value,
                    width,
                });
            }
            if cell_span(entry.cell, width).is_none() {
                return Err(PlanError::FieldAddress { field });
            }
            if let Some(other) = self.fields[..field]
                .iter()
                .position(|earlier| overlaps(earlier, entry))
            {
                return Err(PlanError::Overlap { field, other });
            }
        }
        if let Some(probe) = self
            .probes
            .iter()
            .position(|probe| cell_span(probe.cell, probe.width).is_none())
        {
            return Err(PlanError::ProbeAddress { probe });
        }
        Ok(())
    }

    /// Validates the plan, then yields its inputs one at a time.
    pub fn inputs(&self) -> Result<PlanInputs<'_>, PlanError> {
        self.validate()?;
        Ok(PlanInputs {
            plan: self,
            index: 0,
            state: self.seed,
        })
    }
}

const fn width_bytes(width: Width) -> u64 {
    width.bits() as u64 / 8
}

/// The half-open byte range of a memory cell, or `Some((0, 0))` for a
/// register; `None` when the range wraps.
fn cell_span(cell: StateCell, width: Width) -> Option<(u64, u64)> {
    match cell {
        StateCell::Register { .. } => Some((0, 0)),
        StateCell::Memory { va } => Some((va, va.checked_add(width_bytes(width))?)),
    }
}

fn overlaps(left: &InputField, right: &InputField) -> bool {
    match (left.cell, right.cell) {
        (StateCell::Register { register: a }, StateCell::Register { register: b }) => a == b,
        (StateCell::Memory { .. }, StateCell::Memory { .. }) => {
            match (
                cell_span(left.cell, left.width),
                cell_span(right.cell, right.width),
            ) {
                (Some((a, a_end)), Some((b, b_end))) => a < b_end && b < a_end,
                _ => true,
            }
        }
        _ => false,
    }
}

/// The inputs of a validated [`OraclePlan`], generated on demand.
#[derive(Debug, Clone)]
pub struct PlanInputs<'a> {
    plan: &'a OraclePlan,
    index: u32,
    state: u32,
}

impl Iterator for PlanInputs<'_> {
    type Item = Input;

    fn next(&mut self) -> Option<Input> {
        if self.index >= self.plan.inputs {
            return None;
        }
        let index = self.index;
        self.index += 1;
        self.state = self
            .state
            .wrapping_mul(LCG_MULTIPLIER)
            .wrapping_add(LCG_INCREMENT);
        let mut boundary = false;
        let mut registers = Vec::new();
        let mut memory = Vec::new();
        for field in &self.plan.fields {
            let value = match field.edges.get(index as usize) {
                Some(&edge) => {
                    boundary = true;
                    edge
                }
                None => field.draw.value(self.state, index) & field.width.mask(),
            };
            match field.cell {
                StateCell::Register { register } => {
                    registers.push(RegisterInput { register, value });
                }
                StateCell::Memory { va } => memory.push(MemoryInput {
                    va,
                    bytes: value.to_le_bytes()[..width_bytes(field.width) as usize].to_vec(),
                }),
            }
        }
        Some(Input {
            index,
            origin: if boundary {
                InputOrigin::Boundary
            } else {
                InputOrigin::Seeded
            },
            registers,
            xmm: Vec::new(),
            memory,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.plan.inputs.saturating_sub(self.index) as usize;
        (left, Some(left))
    }
}

/// How one oracle run stopped instead of returning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Stop {
    /// Control reached an address with no instruction.
    MissingCode { at: u64 },
    /// An instruction the run cannot decode or model.
    Unsupported { at: u64 },
    /// The step budget ran out.
    StepBudget { at: u64 },
    /// A conditional read a flag nothing defined. Interpreters report where
    /// and the evaluator reports which flag, so each is optional.
    UndefinedFlag {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flag: Option<FlagName>,
    },
    /// Any other stop. It never pairs: two `Other` stops are incomparable,
    /// and an `Other` stop against anything else is a divergence.
    Other {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<u64>,
        message: String,
    },
}

impl Stop {
    /// The stop an evaluator error stands for; `None` for a cancellation,
    /// which is not an observation.
    pub fn from_eval_error(error: &EvalError) -> Option<Self> {
        Some(match error {
            EvalError::Cancelled => return None,
            EvalError::MissingInstruction(at) => Self::MissingCode { at: *at },
            EvalError::Unsupported(at) => Self::Unsupported { at: *at },
            EvalError::StepBudget(at) => Self::StepBudget { at: *at },
            EvalError::UndefinedFlag(name) => Self::UndefinedFlag {
                at: None,
                flag: FlagName::from_mnemonic(name),
            },
            other => Self::Other {
                at: None,
                message: bounded(&other.to_string(), MAX_MESSAGE_BYTES),
            },
        })
    }

    /// Whether two stops are the same behavior: the same class, with every
    /// address and flag that both sides report equal. `Other` never pairs.
    pub fn pairs_with(&self, other: &Self) -> bool {
        let agree = |left: Option<u64>, right: Option<u64>| {
            left.zip(right).is_none_or(|(left, right)| left == right)
        };
        match (self, other) {
            (Self::MissingCode { at: a }, Self::MissingCode { at: b })
            | (Self::Unsupported { at: a }, Self::Unsupported { at: b })
            | (Self::StepBudget { at: a }, Self::StepBudget { at: b }) => a == b,
            (Self::UndefinedFlag { at: a, flag: f }, Self::UndefinedFlag { at: b, flag: g }) => {
                agree(*a, *b) && f.zip(*g).is_none_or(|(f, g)| f == g)
            }
            _ => false,
        }
    }

    /// Where the run stopped, when known.
    pub const fn at(&self) -> Option<u64> {
        match *self {
            Self::MissingCode { at } | Self::Unsupported { at } | Self::StepBudget { at } => {
                Some(at)
            }
            Self::UndefinedFlag { at, .. } | Self::Other { at, .. } => at,
        }
    }

    fn bound(&mut self) {
        if let Self::Other { message, .. } = self
            && message.len() > MAX_MESSAGE_BYTES
        {
            *message = bounded(message, MAX_MESSAGE_BYTES);
        }
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCode { at } => write!(f, "no instruction at {at:#x}"),
            Self::Unsupported { at } => write!(f, "unsupported instruction at {at:#x}"),
            Self::StepBudget { at } => write!(f, "step budget exhausted at {at:#x}"),
            Self::UndefinedFlag { at, flag } => {
                f.write_str("a conditional read an undefined flag")?;
                if let Some(flag) = flag {
                    write!(f, " {}", flag.mnemonic())?;
                }
                if let Some(at) = at {
                    write!(f, " at {at:#x}")?;
                }
                Ok(())
            }
            Self::Other { message, .. } => f.write_str(message),
        }
    }
}

/// How one oracle run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum End {
    /// The run returned to its caller. When both sides report the return
    /// address, they must agree. In the shared [`Divergence`] of a
    /// termination mismatch, a return without an address is shown as
    /// `ObservedValue::Absent`: that side has no stop.
    Returned {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        return_address: Option<u64>,
    },
    Stopped {
        stop: Stop,
    },
}

impl End {
    fn observed(&self) -> ObservedValue {
        match self {
            Self::Returned {
                return_address: Some(return_address),
            } => ObservedValue::Returned {
                return_address: *return_address,
            },
            Self::Returned {
                return_address: None,
            } => ObservedValue::Absent,
            Self::Stopped { stop } => ObservedValue::Stopped {
                va: stop.at(),
                message: stop.to_string(),
            },
        }
    }
}

/// What one oracle saw on one input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub end: End,
    /// After a return, one value per plan probe in order, each within its
    /// probe's width. Empty after a stop.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<u64>,
    /// Steps the run took, in the oracle's own unit. Reported, never compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<u32>,
}

impl Observation {
    fn check(&self, probes: &[Probe]) -> Result<(), String> {
        match self.end {
            End::Returned { .. } if self.values.len() != probes.len() => Err(format!(
                "{} values for {} probes",
                self.values.len(),
                probes.len()
            )),
            End::Returned { .. } => match self
                .values
                .iter()
                .zip(probes)
                .position(|(value, probe)| value & !probe.width.mask() != 0)
            {
                Some(index) => Err(format!(
                    "value {:#x} of probe {index} is wider than {:?}",
                    self.values[index], probes[index].width
                )),
                None => Ok(()),
            },
            End::Stopped { .. } if !self.values.is_empty() => {
                Err("a stopped run reported probe values".into())
            }
            End::Stopped { .. } => Ok(()),
        }
    }
}

/// Where an oracle's behavior comes from, which decides the claim label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionKind {
    /// A reference interpreter or IR emulation in this process. No sample code
    /// runs. Agreement is labeled tested.
    Modeled,
    /// Sample code ran natively at `place`, or a recording of such a run is
    /// replayed (spec section 4.10). Agreement is labeled observed (contract
    /// C4, decision A27).
    Native { place: String },
}

/// The name and execution kind of an oracle, recorded in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleInfo {
    pub name: String,
    pub execution: ExecutionKind,
}

impl OracleInfo {
    fn bounded(mut self) -> Self {
        self.name = bounded(&self.name, MAX_NAME_BYTES);
        if let ExecutionKind::Native { place } = &mut self.execution {
            *place = bounded(place, MAX_NAME_BYTES);
        }
        self
    }
}

/// What [`compare`] asks of one oracle run.
#[derive(Clone, Copy)]
pub struct RunRequest<'a> {
    /// The values to report after a return, in order.
    pub probes: &'a [Probe],
    /// The step budget for this run, at most [`HARD_MAX_STEPS`].
    pub max_steps: u32,
    pub cancel: Cancellation<'a>,
}

/// Why an oracle produced no observation for an input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OracleError {
    /// No provider is configured, a required confirmation was not given, or a
    /// recording lacks what the oracle needs.
    #[error("the oracle is unavailable: {reason}")]
    Unavailable { reason: String },
    #[error("the oracle cannot apply this input: {reason}")]
    UnsupportedInput { reason: String },
    #[error("the oracle cannot report this probe: {reason}")]
    UnsupportedProbe { reason: String },
    #[error("the oracle run was canceled")]
    Cancelled,
}

/// A source of behavior: one input in, one observation out.
///
/// Implementations: T12's [`FixtureOracle`], and later `ImageOracle` and
/// `TraceOracle`; T17's `NativeFixtureOracle`, `IrOracle`, and `GuestOracle`
/// (contracts C6 and D20).
///
/// Contract:
/// - A stop of the code under test (a trap, an unmodeled operation, an
///   exhausted step budget) is an [`Observation`] with [`End::Stopped`], not
///   an error. `Err` means this oracle cannot produce an observation for this
///   input at all, and it stops the comparison.
/// - After a return, `values` holds one value per `request.probes` entry, in
///   order, within the probe's width. An oracle that cannot read a probe
///   returns [`OracleError::UnsupportedProbe`].
/// - Input state the oracle does not model is refused with
///   [`OracleError::UnsupportedInput`], never ignored. State an input does not
///   set takes the oracle's documented default.
/// - The run stays within `request.max_steps` and checks `request.cancel`
///   where it can, returning [`OracleError::Cancelled`].
/// - The same input gives the same observation.
pub trait Oracle {
    fn info(&self) -> OracleInfo;

    fn observe(
        &mut self,
        input: &Input,
        request: &RunRequest<'_>,
    ) -> Result<Observation, OracleError>;
}

/// Budgets of one comparison (spec section 4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareLimits {
    /// Inputs run; clamped to [`HARD_MAX_INPUTS`].
    pub max_inputs: u32,
    /// Steps per oracle run; clamped to [`HARD_MAX_STEPS`].
    pub max_steps: u32,
}

impl Default for CompareLimits {
    fn default() -> Self {
        Self {
            max_inputs: DEFAULT_MAX_INPUTS,
            max_steps: HARD_MAX_STEPS,
        }
    }
}

impl CompareLimits {
    fn inputs(&self) -> u32 {
        self.max_inputs.min(HARD_MAX_INPUTS)
    }

    fn steps(&self) -> u32 {
        self.max_steps.min(HARD_MAX_STEPS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    /// The first input on which the subject (`actual`) and the reference
    /// (`expected`) differ. `first_vinsn` is the bytecode offset of the first
    /// virtual instruction whose effects differ; it is `None` until T03-P2b's
    /// step observer exists (T12-M8).
    Divergence {
        input: u32,
        first_vinsn: Option<u32>,
        expected: Observation,
        actual: Observation,
    },
    /// The oracle returned an error for `input`; the comparison stopped there.
    OracleUnavailable {
        oracle: String,
        input: u32,
        reason: String,
    },
    /// The oracle broke the [`Oracle`] contract for `input`; the comparison
    /// stopped there.
    MalformedObservation {
        oracle: String,
        input: u32,
        reason: String,
    },
    BudgetExhausted {
        stage: String,
        limit: u32,
    },
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Divergence {
                input, first_vinsn, ..
            } => {
                write!(f, "Lifted and reference behavior differ on input {input}")?;
                match first_vinsn {
                    Some(offset) => write!(f, ", first at bytecode offset {offset:#x}."),
                    None => f.write_str("."),
                }
            }
            Self::OracleUnavailable {
                oracle,
                input,
                reason,
            } => write!(
                f,
                "Oracle {oracle} produced nothing for input {input}: {reason}"
            ),
            Self::MalformedObservation {
                oracle,
                input,
                reason,
            } => write!(
                f,
                "Oracle {oracle} returned a malformed observation for input {input}: {reason}."
            ),
            Self::BudgetExhausted { stage, limit } => {
                write!(f, "The {stage} budget of {limit} inputs ran out.")
            }
        }
    }
}

/// Why a comparison ended before the end of its plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// [`CompareLimits::max_inputs`] ran out.
    Budget,
    Cancelled,
    /// An oracle returned an error or a malformed observation.
    Oracle,
}

/// Stops that paired by class (see [`Stop::pairs_with`]).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopCounts {
    pub missing_code: u32,
    pub unsupported: u32,
    pub step_budget: u32,
    pub undefined_flag: u32,
}

impl StopCounts {
    pub const fn total(&self) -> u32 {
        self.missing_code + self.unsupported + self.step_budget + self.undefined_flag
    }

    fn add(&mut self, stop: &Stop) {
        match stop {
            Stop::MissingCode { .. } => self.missing_code += 1,
            Stop::Unsupported { .. } => self.unsupported += 1,
            Stop::StepBudget { .. } => self.step_budget += 1,
            Stop::UndefinedFlag { .. } => self.undefined_flag += 1,
            // `Other` never pairs.
            Stop::Other { .. } => {}
        }
    }
}

/// The result of one [`compare`] run.
///
/// Every input counts once: `inputs_run = agreed_returns +
/// paired_stops.total() + incomparable + divergences`. Only returns that agree
/// count toward the claim, so code that stops on every input is never
/// labeled tested (as in T03's validator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorReport {
    pub subject: OracleInfo,
    pub reference: OracleInfo,
    pub seed: u32,
    pub planned_inputs: u32,
    /// Inputs both oracles observed.
    pub inputs_run: u32,
    /// Both sides returned with equal probe values (and equal return addresses
    /// where both report one).
    pub agreed_returns: u32,
    /// Both sides stopped the same way.
    pub paired_stops: StopCounts,
    /// Both sides stopped for reasons this module does not classify.
    pub incomparable: u32,
    pub divergences: u32,
    /// The claim (contract C4). Its [`Coverage`] is all zeros, meaning not
    /// measured, until a step observer exists (see the module documentation).
    pub validation: Validation,
    /// At most one [`Diagnostic::Divergence`] (the first), then any stop.
    pub diagnostics: Vec<Diagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
}

impl BehaviorReport {
    /// The first divergence, if any input diverged.
    pub fn first_divergence(&self) -> Option<&Diagnostic> {
        self.diagnostics
            .iter()
            .find(|diagnostic| matches!(diagnostic, Diagnostic::Divergence { .. }))
    }
}

enum Verdict {
    Agreed,
    Paired,
    Incomparable,
    Diverged(Divergence),
}

fn judge(expected: &Observation, actual: &Observation, probes: &[Probe]) -> Verdict {
    let termination = || Divergence {
        observable: Observable::Termination,
        expected: expected.end.observed(),
        actual: actual.end.observed(),
        first_va: None,
    };
    match (&expected.end, &actual.end) {
        (
            End::Returned {
                return_address: left,
            },
            End::Returned {
                return_address: right,
            },
        ) => {
            if left.zip(*right).is_some_and(|(left, right)| left != right) {
                return Verdict::Diverged(termination());
            }
            let differs = probes
                .iter()
                .zip(expected.values.iter().zip(&actual.values))
                .find(|(_, (expected, actual))| expected != actual);
            match differs {
                Some((probe, (&expected, &actual))) => Verdict::Diverged(Divergence {
                    observable: probe.observable(),
                    expected: ObservedValue::Bits { bits: expected },
                    actual: ObservedValue::Bits { bits: actual },
                    first_va: None,
                }),
                None => Verdict::Agreed,
            }
        }
        (End::Stopped { stop: left }, End::Stopped { stop: right }) if left.pairs_with(right) => {
            Verdict::Paired
        }
        (
            End::Stopped {
                stop: Stop::Other { .. },
            },
            End::Stopped {
                stop: Stop::Other { .. },
            },
        ) => Verdict::Incomparable,
        _ => Verdict::Diverged(termination()),
    }
}

enum Failure {
    Cancelled,
    Oracle {
        diagnostic: Box<Diagnostic>,
        reason: InconclusiveReason,
    },
}

/// One oracle run, with the observation checked against the [`Oracle`]
/// contract and its strings bounded.
fn observe_checked(
    oracle: &mut dyn Oracle,
    name: &str,
    input: &Input,
    request: &RunRequest<'_>,
) -> Result<Observation, Failure> {
    let mut observation = match oracle.observe(input, request) {
        Ok(observation) => observation,
        Err(OracleError::Cancelled) => return Err(Failure::Cancelled),
        Err(error) => {
            let message = bounded(&error.to_string(), MAX_MESSAGE_BYTES);
            let reason = match error {
                OracleError::Unavailable { .. } => InconclusiveReason::NoValidator,
                _ => InconclusiveReason::Evaluator {
                    message: message.clone(),
                },
            };
            return Err(Failure::Oracle {
                diagnostic: Box::new(Diagnostic::OracleUnavailable {
                    oracle: name.into(),
                    input: input.index,
                    reason: message,
                }),
                reason,
            });
        }
    };
    if let End::Stopped { stop } = &mut observation.end {
        stop.bound();
    }
    observation
        .check(request.probes)
        .map_err(|reason| Failure::Oracle {
            diagnostic: Box::new(Diagnostic::MalformedObservation {
                oracle: name.into(),
                input: input.index,
                reason: bounded(&reason, MAX_MESSAGE_BYTES),
            }),
            reason: InconclusiveReason::Evaluator {
                message: format!("oracle {name} broke the observation contract"),
            },
        })?;
    Ok(observation)
}

/// Runs every input of `plan` through `reference` (expected) and `subject`
/// (actual) and reports how they compare.
///
/// The comparison runs inputs in plan order and stops early on cancellation,
/// on [`CompareLimits::max_inputs`], or when an oracle fails, keeping what it
/// counted so far. Only an invalid plan is an error.
pub fn compare(
    subject: &mut dyn Oracle,
    reference: &mut dyn Oracle,
    plan: &OraclePlan,
    limits: &CompareLimits,
    cancel: Cancellation<'_>,
) -> Result<BehaviorReport, PlanError> {
    let inputs = plan.inputs()?;
    let subject_info = subject.info().bounded();
    let reference_info = reference.info().bounded();
    let max_inputs = limits.inputs();
    let request = RunRequest {
        probes: &plan.probes,
        max_steps: limits.steps(),
        cancel,
    };
    let mut report = BehaviorReport {
        subject: subject_info,
        reference: reference_info,
        seed: plan.seed,
        planned_inputs: plan.inputs,
        inputs_run: 0,
        agreed_returns: 0,
        paired_stops: StopCounts::default(),
        incomparable: 0,
        divergences: 0,
        validation: Validation::Inconclusive {
            reason: InconclusiveReason::NoComparableInputs,
        },
        diagnostics: Vec::new(),
        stop_reason: None,
    };
    let mut counterexample = None;
    let mut failure_reason = None;
    for input in inputs.take(max_inputs as usize) {
        if cancel.check().is_err() {
            report.stop_reason = Some(StopReason::Cancelled);
            break;
        }
        let observed = observe_checked(reference, &report.reference.name, &input, &request)
            .and_then(|expected| {
                observe_checked(subject, &report.subject.name, &input, &request)
                    .map(|actual| (expected, actual))
            });
        let (expected, actual) = match observed {
            Ok(pair) => pair,
            Err(Failure::Cancelled) => {
                report.stop_reason = Some(StopReason::Cancelled);
                break;
            }
            Err(Failure::Oracle { diagnostic, reason }) => {
                report.diagnostics.push(*diagnostic);
                report.stop_reason = Some(StopReason::Oracle);
                failure_reason = Some(reason);
                break;
            }
        };
        report.inputs_run += 1;
        match judge(&expected, &actual, &plan.probes) {
            Verdict::Agreed => report.agreed_returns += 1,
            Verdict::Paired => {
                if let End::Stopped { stop } = &expected.end {
                    report.paired_stops.add(stop);
                }
            }
            Verdict::Incomparable => report.incomparable += 1,
            Verdict::Diverged(divergence) => {
                report.divergences += 1;
                if counterexample.is_none() {
                    report.diagnostics.push(Diagnostic::Divergence {
                        input: input.index,
                        first_vinsn: None,
                        expected,
                        actual,
                    });
                    counterexample = Some((input, divergence));
                }
            }
        }
    }
    if report.stop_reason.is_none() && plan.inputs > max_inputs {
        report.diagnostics.push(Diagnostic::BudgetExhausted {
            stage: "compare".into(),
            limit: max_inputs,
        });
        report.stop_reason = Some(StopReason::Budget);
    }
    let native = [&report.subject, &report.reference]
        .iter()
        .any(|info| matches!(info.execution, ExecutionKind::Native { .. }));
    report.validation = match counterexample {
        Some((counterexample, divergence)) => Validation::Rejected {
            counterexample,
            divergence,
        },
        None if report.agreed_returns > 0 && native => Validation::Observed {
            runs: report.agreed_returns,
            coverage: Coverage::default(),
        },
        None if report.agreed_returns > 0 => Validation::Tested {
            inputs: report.agreed_returns,
            seed: u64::from(plan.seed),
            coverage: Coverage::default(),
        },
        None => Validation::Inconclusive {
            reason: match (failure_reason, report.stop_reason) {
                (Some(reason), _) => reason,
                (None, Some(StopReason::Cancelled)) => InconclusiveReason::Cancelled,
                (None, Some(StopReason::Budget)) if report.inputs_run == 0 => {
                    InconclusiveReason::Budget {
                        budget: BudgetKind::ValidatorInputs,
                    }
                }
                _ => InconclusiveReason::NoComparableInputs,
            },
        },
    };
    Ok(report)
}

/// The fixture VM as an oracle, through its public interpreter
/// ([`fixture_vm::Program::run`]) or its lifted IR ([`fixture_vm::run_lifted`]).
///
/// Inputs: RCX is the addend and RDX the count, each at most 32 bits; memory
/// at [`FIXTURE_SLOT_BASE`] fills the four 32-bit slots. Unset state is zero.
/// Any other register, any vector register, and memory outside the slots are
/// refused. Probes: the low 8, 16, or 32 bits of RAX (VM register r0, the
/// return value) and memory inside the slots. Stop addresses are bytecode
/// offsets, which equal the lifted IR's VAs.
pub struct FixtureOracle<'a> {
    backend: FixtureBackend<'a>,
}

enum FixtureBackend<'a> {
    Interpreter(&'a fixture_vm::Program<'a>),
    Lifted(&'a ir::Function),
}

impl<'a> FixtureOracle<'a> {
    /// The reference interpreter.
    pub fn interpreter(program: &'a fixture_vm::Program<'a>) -> Self {
        Self {
            backend: FixtureBackend::Interpreter(program),
        }
    }

    /// Lifted fixture IR, run in the evaluator with the fixture's binding.
    pub fn lifted(function: &'a ir::Function) -> Self {
        Self {
            backend: FixtureBackend::Lifted(function),
        }
    }

    /// The return value and the four slots, the outputs `fixture_vm` checks.
    pub fn probes() -> Vec<Probe> {
        let slots = (0..FIXTURE_SLOTS as u64).map(|slot| StateCell::Memory {
            va: FIXTURE_SLOT_BASE + 4 * slot,
        });
        std::iter::once(StateCell::Register { register: Gpr::Rax })
            .chain(slots)
            .map(|cell| Probe {
                cell,
                width: Width::W32,
            })
            .collect()
    }

    /// The generator of the `fixture_vm` equivalence test, re-implemented as
    /// a plan: addend 0, then `u32::MAX` twice, then the LCG state rotated
    /// left by 7; count 0, 1, 2, 1000, then the index modulo 64; slots
    /// `[state ^ 0x51, 0xffff_ffff, state.rotate_right(11), index]`.
    pub fn plan(inputs: u32) -> OraclePlan {
        let field = |cell, edges: &[u64], draw| InputField {
            cell,
            width: Width::W32,
            edges: edges.to_vec(),
            draw,
        };
        let slot = |index: u64| StateCell::Memory {
            va: FIXTURE_SLOT_BASE + 4 * index,
        };
        let max = u64::from(u32::MAX);
        OraclePlan {
            seed: FIXTURE_SEED,
            inputs,
            fields: vec![
                field(
                    StateCell::Register { register: Gpr::Rcx },
                    &[0, max, max],
                    Draw::Lcg {
                        rotate_left: 7,
                        xor: 0,
                    },
                ),
                field(
                    StateCell::Register { register: Gpr::Rdx },
                    &[0, 1, 2, 1000],
                    Draw::Index { modulo: Some(64) },
                ),
                field(
                    slot(0),
                    &[],
                    Draw::Lcg {
                        rotate_left: 0,
                        xor: 0x51,
                    },
                ),
                field(slot(1), &[], Draw::Constant { value: max }),
                // A right rotation by 11 of a 32-bit word is a left rotation by 21.
                field(
                    slot(2),
                    &[],
                    Draw::Lcg {
                        rotate_left: 21,
                        xor: 0,
                    },
                ),
                field(slot(3), &[], Draw::Index { modulo: None }),
            ],
            probes: Self::probes(),
        }
    }
}

impl Oracle for FixtureOracle<'_> {
    fn info(&self) -> OracleInfo {
        OracleInfo {
            name: match self.backend {
                FixtureBackend::Interpreter(_) => "fixture_vm.interpreter",
                FixtureBackend::Lifted(_) => "fixture_vm.lifted_ir",
            }
            .into(),
            execution: ExecutionKind::Modeled,
        }
    }

    fn observe(
        &mut self,
        input: &Input,
        request: &RunRequest<'_>,
    ) -> Result<Observation, OracleError> {
        request.cancel.check().map_err(|_| OracleError::Cancelled)?;
        let probes = request
            .probes
            .iter()
            .map(FixtureProbe::new)
            .collect::<Result<Vec<_>, _>>()?;
        let input = fixture_input(input)?;
        let result = match self.backend {
            FixtureBackend::Interpreter(program) => program.run(input, request.max_steps),
            FixtureBackend::Lifted(function) => {
                fixture_vm::run_lifted(function, input, request.max_steps)
            }
        };
        Ok(match result {
            Ok(output) => Observation {
                end: End::Returned {
                    return_address: None,
                },
                values: probes.iter().map(|probe| probe.read(&output)).collect(),
                steps: Some(output.steps),
            },
            Err(error) => Observation {
                end: End::Stopped {
                    stop: fixture_stop(error)?,
                },
                values: Vec::new(),
                steps: None,
            },
        })
    }
}

fn fixture_stop(error: fixture_vm::Error) -> Result<Stop, OracleError> {
    use fixture_vm::Error;
    Ok(match error {
        Error::Offset(at) => Stop::MissingCode { at: at.into() },
        Error::Unsupported(at) => Stop::Unsupported { at: at.into() },
        Error::StepBudget(at) => Stop::StepBudget { at: at.into() },
        Error::UndefinedCondition(at) => Stop::UndefinedFlag {
            at: Some(at.into()),
            flag: None,
        },
        Error::Cancelled(_) => return Err(OracleError::Cancelled),
        Error::Ir(error) => return Stop::from_eval_error(&error).ok_or(OracleError::Cancelled),
        error @ (Error::Header | Error::Size) => Stop::Other {
            at: None,
            message: error.to_string(),
        },
    })
}

fn fixture_input(input: &Input) -> Result<fixture_vm::Input, OracleError> {
    let refuse = |reason: String| Err(OracleError::UnsupportedInput { reason });
    if let Some(xmm) = input.xmm.first() {
        return refuse(format!(
            "it sets {:?}; the fixture VM has no vector registers",
            xmm.register
        ));
    }
    let (mut addend, mut count) = (None, None);
    for entry in &input.registers {
        let target = match entry.register {
            Gpr::Rcx => &mut addend,
            Gpr::Rdx => &mut count,
            other => {
                return refuse(format!(
                    "it sets {other:?}; fixture inputs are RCX (addend) and RDX (count)"
                ));
            }
        };
        let Ok(value) = u32::try_from(entry.value) else {
            return refuse(format!(
                "it sets {:?} to {:#x}, wider than the fixture's 32-bit registers",
                entry.register, entry.value
            ));
        };
        if target.replace(value).is_some() {
            return refuse(format!("it sets {:?} twice", entry.register));
        }
    }
    let mut bytes = [0u8; FIXTURE_SLOT_BYTES];
    let mut written = [false; FIXTURE_SLOT_BYTES];
    for entry in &input.memory {
        let Some(start) = slot_offset(entry.va, entry.bytes.len()) else {
            return refuse(format!(
                "it writes {} bytes at {:#x}, outside the fixture slots at {FIXTURE_SLOT_BASE:#x}..{:#x}",
                entry.bytes.len(),
                entry.va,
                FIXTURE_SLOT_BASE + FIXTURE_SLOT_BYTES as u64
            ));
        };
        for (offset, &byte) in (start..).zip(&entry.bytes) {
            if std::mem::replace(&mut written[offset], true) {
                return refuse(format!(
                    "it writes slot byte {offset} more than once (entry at {:#x})",
                    entry.va
                ));
            }
            bytes[offset] = byte;
        }
    }
    let slots = std::array::from_fn(|slot| {
        let at = 4 * slot;
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    });
    Ok(fixture_vm::Input {
        addend: addend.unwrap_or(0),
        count: count.unwrap_or(0),
        slots,
    })
}

/// The offset of `len` bytes at `va` inside the fixture slots, or `None`
/// when any byte falls outside them.
fn slot_offset(va: u64, len: usize) -> Option<usize> {
    let start = usize::try_from(va.checked_sub(FIXTURE_SLOT_BASE)?).ok()?;
    (start.checked_add(len)? <= FIXTURE_SLOT_BYTES).then_some(start)
}

enum FixtureProbe {
    /// The low bits of VM register r0 under this mask.
    Value { mask: u64 },
    /// `len` slot bytes from `start`, little-endian.
    Slots { start: usize, len: usize },
}

impl FixtureProbe {
    fn new(probe: &Probe) -> Result<Self, OracleError> {
        let len = width_bytes(probe.width) as usize;
        match probe.cell {
            StateCell::Register { register: Gpr::Rax } if probe.width.bits() <= 32 => {
                Ok(Self::Value {
                    mask: probe.width.mask(),
                })
            }
            StateCell::Memory { va } => match slot_offset(va, len) {
                Some(start) => Ok(Self::Slots { start, len }),
                None => Err(OracleError::UnsupportedProbe {
                    reason: format!("{len} bytes at {va:#x} are outside the fixture slots"),
                }),
            },
            StateCell::Register { register } => Err(OracleError::UnsupportedProbe {
                reason: format!(
                    "{register:?} as {:?}; the fixture reports only the low 32 bits of RAX",
                    probe.width
                ),
            }),
        }
    }

    fn read(&self, output: &fixture_vm::Output) -> u64 {
        match *self {
            Self::Value { mask } => u64::from(output.value) & mask,
            Self::Slots { start, len } => {
                let mut slots = [0u8; FIXTURE_SLOT_BYTES];
                for (chunk, value) in slots.as_chunks_mut::<4>().0.iter_mut().zip(output.slots) {
                    *chunk = value.to_le_bytes();
                }
                let mut word = [0u8; 8];
                // `new` checked `start + len <= FIXTURE_SLOT_BYTES` and `len <= 8`.
                word[..len].copy_from_slice(&slots[start..start + len]);
                u64::from_le_bytes(word)
            }
        }
    }
}

/// `text` cut to at most `limit` bytes at a character boundary.
fn bounded(text: &str, limit: usize) -> String {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture_vm::{Output, Program, reference_fixture, run_lifted};
    use crate::ir::deobf::XmmInput;
    use crate::ir::{Alu, Operation};
    use crate::test_mutations as mutations;
    use std::cell::Cell;

    /// The fixture container header, checked against `reference_fixture`.
    const HEADER: &[u8] = b"ALVM\x01\r\n\0";

    /// The input generator of `fixture_vm`'s equivalence test, copied
    /// verbatim so the plan is checked against the original, not itself.
    fn original_inputs() -> Vec<fixture_vm::Input> {
        let mut state = 0x6e4c_016du32;
        (0..512)
            .map(|index| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                fixture_vm::Input {
                    addend: match index {
                        0 => 0,
                        1 | 2 => u32::MAX,
                        _ => state.rotate_left(7),
                    },
                    count: match index {
                        0 => 0,
                        1 => 1,
                        2 => 2,
                        3 => 1000,
                        _ => index % 64,
                    },
                    slots: [state ^ 0x51, 0xffff_ffff, state.rotate_right(11), index],
                }
            })
            .collect()
    }

    /// The high-level meaning of `reference_fixture`, with the loop's add
    /// optionally replaced by a subtract.
    fn closed_form(input: fixture_vm::Input, subtract: bool) -> Output {
        let mut value = 0u32;
        for _ in 0..input.count {
            let stepped = if subtract {
                value.wrapping_sub(input.addend)
            } else {
                value.wrapping_add(input.addend)
            };
            value = stepped ^ input.slots[0];
        }
        let mut slots = input.slots;
        slots[1] = value;
        Output {
            value,
            slots,
            steps: if input.count == 0 {
                7
            } else {
                6 + 5 * input.count
            },
        }
    }

    fn observation(output: Output) -> Observation {
        Observation {
            end: End::Returned {
                return_address: None,
            },
            values: std::iter::once(output.value)
                .chain(output.slots)
                .map(u64::from)
                .collect(),
            steps: Some(output.steps),
        }
    }

    /// An oracle written outside the module, as T17's are: the closed form.
    struct ClosedForm;

    impl Oracle for ClosedForm {
        fn info(&self) -> OracleInfo {
            OracleInfo {
                name: "closed_form".into(),
                execution: ExecutionKind::Modeled,
            }
        }

        fn observe(
            &mut self,
            input: &Input,
            request: &RunRequest<'_>,
        ) -> Result<Observation, OracleError> {
            assert_eq!(request.probes, FixtureOracle::probes());
            Ok(observation(closed_form(fixture_input(input)?, false)))
        }
    }

    /// Records every observation of the oracle it wraps.
    struct Recorder<'o> {
        inner: &'o mut dyn Oracle,
        seen: Vec<Observation>,
    }

    impl<'o> Recorder<'o> {
        fn new(inner: &'o mut dyn Oracle) -> Self {
            Self {
                inner,
                seen: Vec::new(),
            }
        }
    }

    impl Oracle for Recorder<'_> {
        fn info(&self) -> OracleInfo {
            self.inner.info()
        }

        fn observe(
            &mut self,
            input: &Input,
            request: &RunRequest<'_>,
        ) -> Result<Observation, OracleError> {
            let observation = self.inner.observe(input, request)?;
            self.seen.push(observation.clone());
            Ok(observation)
        }
    }

    /// Returns scripted results, one per input index, under a chosen identity.
    struct Scripted {
        info: OracleInfo,
        results: Vec<Result<Observation, OracleError>>,
    }

    impl Oracle for Scripted {
        fn info(&self) -> OracleInfo {
            self.info.clone()
        }

        fn observe(
            &mut self,
            input: &Input,
            _: &RunRequest<'_>,
        ) -> Result<Observation, OracleError> {
            self.results[input.index as usize].clone()
        }
    }

    fn modeled(name: &str) -> OracleInfo {
        OracleInfo {
            name: name.into(),
            execution: ExecutionKind::Modeled,
        }
    }

    fn stopped(stop: Stop) -> Observation {
        Observation {
            end: End::Stopped { stop },
            values: Vec::new(),
            steps: None,
        }
    }

    fn limits(max_inputs: u32, max_steps: u32) -> CompareLimits {
        CompareLimits {
            max_inputs,
            max_steps,
        }
    }

    #[test]
    fn fixture_plan_reproduces_the_original_generator_and_slot_layout() {
        let bytes = reference_fixture();
        assert!(bytes.starts_with(HEADER));
        let plan = FixtureOracle::plan(512);
        let generated: Vec<Input> = plan.inputs().unwrap().collect();
        assert_eq!(generated.len(), 512);
        for ((index, input), original) in generated.iter().enumerate().zip(original_inputs()) {
            assert_eq!(input.index as usize, index);
            assert_eq!(fixture_input(input).unwrap(), original, "input {index}");
            let expected_origin = if index < 4 {
                InputOrigin::Boundary
            } else {
                InputOrigin::Seeded
            };
            assert_eq!(input.origin, expected_origin, "input {index}");
        }
        assert_eq!(generated[1].registers[0].value, u64::from(u32::MAX));
        assert_eq!(
            generated[5].memory[1],
            MemoryInput {
                va: FIXTURE_SLOT_BASE + 4,
                bytes: vec![0xff; 4],
            }
        );

        // The plan's slot addresses are the ones the lifted IR reads and writes:
        // `load r3, slot[0]` at 0x04 and `store slot[1], r0` at 0x28.
        let program = Program::parse(&bytes).unwrap();
        let analysis = program.analyze(Cancellation::NEVER).unwrap();
        let displacement = |operation: &Operation| match operation {
            Operation::Move {
                source:
                    ir::Value::Read {
                        location: ir::Location::Memory { address, .. },
                    },
                ..
            }
            | Operation::Move {
                destination: ir::Location::Memory { address, .. },
                ..
            } => Some(address.displacement),
            _ => None,
        };
        assert_eq!(
            displacement(&analysis.ir.instructions[1].operation),
            Some(FIXTURE_SLOT_BASE)
        );
        assert_eq!(
            displacement(&analysis.ir.instructions[10].operation),
            Some(FIXTURE_SLOT_BASE + 4)
        );
    }

    #[test]
    fn the_512_fixture_inputs_agree_through_the_seam() {
        let bytes = reference_fixture();
        let program = Program::parse(&bytes).unwrap();
        let analysis = program.analyze(Cancellation::NEVER).unwrap();
        assert!(analysis.evidence.diagnostics.is_empty());
        let plan = FixtureOracle::plan(512);
        let limits = limits(512, HARD_MAX_STEPS);

        let mut interpreter = FixtureOracle::interpreter(&program);
        let mut lifted = FixtureOracle::lifted(&analysis.ir);
        let mut closed = ClosedForm;
        let mut subject = Recorder::new(&mut lifted);
        let mut reference = Recorder::new(&mut interpreter);
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &limits,
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.inputs_run, 512);
        assert_eq!(report.agreed_returns, 512);
        assert_eq!(report.paired_stops, StopCounts::default());
        assert_eq!((report.divergences, report.incomparable), (0, 0));
        assert!(report.diagnostics.is_empty() && report.stop_reason.is_none());
        assert_eq!(report.subject.name, "fixture_vm.lifted_ir");
        assert_eq!(report.reference.name, "fixture_vm.interpreter");
        assert_eq!(
            report.validation,
            Validation::Tested {
                inputs: 512,
                seed: u64::from(FIXTURE_SEED),
                coverage: Coverage::default(),
            }
        );
        assert_eq!(
            report.validation.summary(),
            "tested on 512 inputs (seed 0x6e4c016d)"
        );

        // Both sides also match the closed form, observable by observable and
        // step by step, as the original test asserts.
        let expected: Vec<Observation> = original_inputs()
            .into_iter()
            .map(|input| observation(closed_form(input, false)))
            .collect();
        assert_eq!(subject.seen, expected);
        assert_eq!(reference.seen, expected);
        for oracle in [&mut interpreter as &mut dyn Oracle, &mut lifted] {
            let report = compare(oracle, &mut closed, &plan, &limits, Cancellation::NEVER).unwrap();
            assert_eq!(report.agreed_returns, 512, "{}", report.subject.name);
            assert_eq!(report.divergences, 0, "{}", report.subject.name);
        }

        // Reports are deterministic.
        let again = compare(
            &mut FixtureOracle::lifted(&analysis.ir),
            &mut FixtureOracle::interpreter(&program),
            &plan,
            &limits,
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&again).unwrap(),
            serde_json::to_string(&report).unwrap()
        );
    }

    #[test]
    fn fixture_mutations_pair_outcomes_like_the_existing_test() {
        use crate::ir::evaluate::EvalError;
        use fixture_vm::Error;

        const CASES: usize = 256;
        const STEPS: u32 = 64;
        let bytes = |words: &[[u8; 4]]| -> Vec<u8> {
            HEADER
                .iter()
                .copied()
                .chain(words.iter().flatten().copied())
                .collect()
        };
        let seeds = [
            reference_fixture(),
            bytes(&[[0x20, 0, 8, 0], [0x21, 0, 4, 0], [0x22, 0, 0, 0]]),
            bytes(&[[0x21, 0, 0, 0], [0x17, 3, 2, 0], [0x22, 0, 0, 0]]),
        ];
        let inputs = [
            fixture_vm::Input {
                addend: 0,
                count: 0,
                slots: [0; 4],
            },
            fixture_vm::Input {
                addend: u32::MAX,
                count: 8,
                slots: [0x8000_0000, 1, 2, 3],
            },
            fixture_vm::Input {
                addend: 42,
                count: 20,
                slots: [0xaf, 0x200, 3, 0x11],
            },
        ];
        // The same three inputs as a plan, given entirely as edge values.
        let column = |value: fn(&fixture_vm::Input) -> u32| -> Vec<u64> {
            inputs.iter().map(|input| u64::from(value(input))).collect()
        };
        let mut plan = FixtureOracle::plan(inputs.len() as u32);
        let columns = [
            column(|input| input.addend),
            column(|input| input.count),
            column(|input| input.slots[0]),
            column(|input| input.slots[1]),
            column(|input| input.slots[2]),
            column(|input| input.slots[3]),
        ];
        for (field, edges) in plan.fields.iter_mut().zip(columns) {
            field.edges = edges;
        }
        let planned: Vec<_> = plan
            .inputs()
            .unwrap()
            .map(|input| fixture_input(&input).unwrap())
            .collect();
        assert_eq!(planned, inputs);

        let start = std::time::Instant::now();
        let (mut accepted, mut returns) = (0, 0);
        let mut traps = StopCounts::default();
        for (index, seed) in seeds.iter().enumerate() {
            for (pass, prefix) in [0, HEADER.len()].into_iter().enumerate() {
                let state = 0x70bc + (2 * index + pass) as u64;
                for (case, body) in
                    mutations::byte_mutations(&seed[prefix..], CASES, state).enumerate()
                {
                    let label = format!("fixture {index}, pass {pass}, case {case}");
                    let mutated = [&seed[..prefix], &body].concat();
                    let Ok(program) = Program::parse(&mutated) else {
                        continue;
                    };
                    accepted += 1;
                    let analysis = program.analyze(Cancellation::NEVER).expect(&label);

                    // The existing test's pairing rules, applied directly.
                    let mut expected_returns = 0;
                    let mut expected = StopCounts::default();
                    for input in inputs {
                        match (
                            program.run(input, STEPS),
                            run_lifted(&analysis.ir, input, STEPS),
                        ) {
                            (Ok(direct), Ok(lifted)) => {
                                assert_eq!(direct, lifted, "{label}: {input:?}");
                                expected_returns += 1;
                            }
                            (
                                Err(Error::Offset(a)),
                                Err(Error::Ir(EvalError::MissingInstruction(b))),
                            ) => {
                                assert_eq!(u64::from(a), b, "{label}");
                                expected.missing_code += 1;
                            }
                            (
                                Err(Error::Unsupported(a)),
                                Err(Error::Ir(EvalError::Unsupported(b))),
                            ) => {
                                assert_eq!(u64::from(a), b, "{label}");
                                expected.unsupported += 1;
                            }
                            (
                                Err(Error::StepBudget(a)),
                                Err(Error::Ir(EvalError::StepBudget(b))),
                            ) => {
                                assert_eq!(u64::from(a), b, "{label}");
                                expected.step_budget += 1;
                            }
                            (
                                Err(Error::UndefinedCondition(_)),
                                Err(Error::Ir(EvalError::UndefinedFlag(_))),
                            ) => expected.undefined_flag += 1,
                            (direct, lifted) => {
                                panic!("{label}: {input:?}, direct {direct:?}, lifted {lifted:?}")
                            }
                        }
                    }

                    let report = compare(
                        &mut FixtureOracle::lifted(&analysis.ir),
                        &mut FixtureOracle::interpreter(&program),
                        &plan,
                        &limits(inputs.len() as u32, STEPS),
                        Cancellation::NEVER,
                    )
                    .expect(&label);
                    assert_eq!(report.inputs_run, 3, "{label}");
                    assert_eq!(report.agreed_returns, expected_returns, "{label}");
                    assert_eq!(report.paired_stops, expected, "{label}");
                    assert_eq!((report.divergences, report.incomparable), (0, 0), "{label}");
                    assert!(report.diagnostics.is_empty(), "{label}");
                    assert!(!report.validation.is_rejected(), "{label}");
                    returns += expected_returns;
                    traps.missing_code += expected.missing_code;
                    traps.unsupported += expected.unsupported;
                    traps.step_budget += expected.step_budget;
                    traps.undefined_flag += expected.undefined_flag;
                }
            }
        }
        assert!((1..1536).contains(&accepted), "{accepted} accepted");
        assert!(returns > 0, "no matching returns");
        // Every pairing rule is exercised.
        assert!(
            traps.missing_code > 0
                && traps.unsupported > 0
                && traps.step_budget > 0
                && traps.undefined_flag > 0,
            "{traps:?}"
        );
        println!(
            "1536 fixture VM mutations through the seam: {accepted} accepted containers, {returns} matching returns, {traps:?} paired stops in {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn a_changed_add_reports_the_first_divergence() {
        let bytes = reference_fixture();
        let program = Program::parse(&bytes).unwrap();
        let mut ir = program.analyze(Cancellation::NEVER).unwrap().ir;
        let adds: Vec<usize> = ir
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, instruction)| {
                matches!(
                    instruction.operation,
                    Operation::Update {
                        operator: Alu::Add,
                        ..
                    }
                )
            })
            .map(|(index, _)| index)
            .collect();
        assert_eq!(adds.len(), 1);
        let Operation::Update { operator, .. } = &mut ir.instructions[adds[0]].operation else {
            unreachable!("filtered above");
        };
        *operator = Alu::Subtract;

        let plan = FixtureOracle::plan(512);
        let report = compare(
            &mut FixtureOracle::lifted(&ir),
            &mut FixtureOracle::interpreter(&program),
            &plan,
            &limits(512, HARD_MAX_STEPS),
            Cancellation::NEVER,
        )
        .unwrap();

        // Where the two closed forms differ, computed independently.
        let differing: Vec<usize> = original_inputs()
            .into_iter()
            .enumerate()
            .filter(|&(_, input)| closed_form(input, false) != closed_form(input, true))
            .map(|(index, _)| index)
            .collect();
        let first = differing[0];
        assert_eq!(first, 1, "input 0 runs the loop zero times");
        let input = original_inputs()[first];
        assert_eq!(report.inputs_run, 512);
        assert_eq!(report.divergences as usize, differing.len());
        assert_eq!(report.agreed_returns as usize, 512 - differing.len());
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(
            report.first_divergence(),
            Some(&Diagnostic::Divergence {
                input: first as u32,
                first_vinsn: None,
                expected: observation(closed_form(input, false)),
                actual: observation(closed_form(input, true)),
            })
        );
        let Validation::Rejected {
            counterexample,
            divergence,
        } = &report.validation
        else {
            panic!("expected a rejection, got {:?}", report.validation);
        };
        assert_eq!(fixture_input(counterexample).unwrap(), input);
        assert_eq!(counterexample.index as usize, first);
        assert_eq!(
            divergence,
            &Divergence {
                observable: Observable::Register { register: Gpr::Rax },
                expected: ObservedValue::Bits {
                    bits: u64::from(closed_form(input, false).value),
                },
                actual: ObservedValue::Bits {
                    bits: u64::from(closed_form(input, true).value),
                },
                first_va: None,
            }
        );
        assert_eq!(report.validation.summary(), "rejected (input 1: rax)");
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["diagnostics"][0]["kind"], "divergence");
        let divergence = json["diagnostics"][0].as_object().unwrap();
        assert!(divergence["first_vinsn"].is_null());
        assert!(
            divergence.contains_key("first_vinsn"),
            "first_vinsn is always written"
        );
        assert_eq!(json["validation"]["kind"], "rejected");
    }

    #[test]
    fn invalid_plans_are_refused_before_any_input_runs() {
        let base = FixtureOracle::plan(8);
        assert_eq!(base.validate(), Ok(()));
        let check = |edit: &dyn Fn(&mut OraclePlan), expected: PlanError| {
            let mut plan = base.clone();
            edit(&mut plan);
            assert_eq!(plan.validate(), Err(expected.clone()));
            let mut never = Scripted {
                info: modeled("never"),
                results: Vec::new(),
            };
            let mut also_never = Scripted {
                info: modeled("never"),
                results: Vec::new(),
            };
            assert_eq!(
                compare(
                    &mut never,
                    &mut also_never,
                    &plan,
                    &CompareLimits::default(),
                    Cancellation::NEVER
                )
                .unwrap_err(),
                expected
            );
        };
        check(&|plan| plan.inputs = 0, PlanError::Inputs(0));
        check(
            &|plan| plan.inputs = HARD_MAX_INPUTS + 1,
            PlanError::Inputs(HARD_MAX_INPUTS + 1),
        );
        check(&|plan| plan.probes.clear(), PlanError::Probes(0));
        check(
            &|plan| plan.probes = vec![plan.probes[0]; MAX_PROBES + 1],
            PlanError::Probes(MAX_PROBES + 1),
        );
        check(
            &|plan| plan.fields = vec![plan.fields[2].clone(); MAX_FIELDS + 1],
            PlanError::Fields(MAX_FIELDS + 1),
        );
        check(
            &|plan| plan.fields[0].edges = vec![0; MAX_EDGES + 1],
            PlanError::Edges {
                field: 0,
                count: MAX_EDGES + 1,
            },
        );
        check(
            &|plan| plan.fields[1].edges.push(1 << 32),
            PlanError::ValueTooWide {
                field: 1,
                value: 1 << 32,
                width: Width::W32,
            },
        );
        check(
            &|plan| plan.fields[3].draw = Draw::Constant { value: 1 << 40 },
            PlanError::ValueTooWide {
                field: 3,
                value: 1 << 40,
                width: Width::W32,
            },
        );
        check(
            &|plan| {
                plan.fields[2].draw = Draw::Lcg {
                    rotate_left: 0,
                    xor: 1 << 33,
                }
            },
            PlanError::ValueTooWide {
                field: 2,
                value: 1 << 33,
                width: Width::W32,
            },
        );
        check(
            &|plan| {
                plan.fields[0].draw = Draw::Lcg {
                    rotate_left: 32,
                    xor: 0,
                }
            },
            PlanError::Rotation {
                field: 0,
                rotate_left: 32,
            },
        );
        check(
            &|plan| plan.fields[1].draw = Draw::Index { modulo: Some(0) },
            PlanError::ZeroModulus { field: 1 },
        );
        check(
            &|plan| plan.fields[1].cell = plan.fields[0].cell,
            PlanError::Overlap { field: 1, other: 0 },
        );
        // An eight-byte cell at slot 0 overlaps slot 1.
        check(
            &|plan| {
                plan.fields[2].width = Width::W64;
                plan.fields[2].draw = Draw::Constant { value: 0 };
            },
            PlanError::Overlap { field: 3, other: 2 },
        );
        check(
            &|plan| plan.fields[5].cell = StateCell::Memory { va: u64::MAX - 2 },
            PlanError::FieldAddress { field: 5 },
        );
        check(
            &|plan| plan.probes[4].cell = StateCell::Memory { va: u64::MAX },
            PlanError::ProbeAddress { probe: 4 },
        );
    }

    #[test]
    fn limits_and_cancellation_stop_early_and_keep_partial_counts() {
        let bytes = reference_fixture();
        let program = Program::parse(&bytes).unwrap();
        let analysis = program.analyze(Cancellation::NEVER).unwrap();
        let plan = FixtureOracle::plan(512);
        let run = |limits: CompareLimits, cancel: Cancellation<'_>| {
            compare(
                &mut FixtureOracle::lifted(&analysis.ir),
                &mut FixtureOracle::interpreter(&program),
                &plan,
                &limits,
                cancel,
            )
            .unwrap()
        };

        let report = run(CompareLimits::default(), Cancellation::NEVER);
        assert_eq!(report.planned_inputs, 512);
        assert_eq!(report.inputs_run, DEFAULT_MAX_INPUTS);
        assert_eq!(report.stop_reason, Some(StopReason::Budget));
        assert_eq!(
            report.diagnostics,
            [Diagnostic::BudgetExhausted {
                stage: "compare".into(),
                limit: DEFAULT_MAX_INPUTS,
            }]
        );
        assert!(matches!(
            report.validation,
            Validation::Tested { inputs: 256, .. }
        ));

        // A request past the hard cap is clamped, not honored.
        assert_eq!(
            CompareLimits {
                max_inputs: u32::MAX,
                max_steps: u32::MAX,
            }
            .inputs(),
            HARD_MAX_INPUTS
        );

        let report = run(limits(0, 100), Cancellation::NEVER);
        assert_eq!(report.inputs_run, 0);
        assert_eq!(
            report.validation,
            Validation::Inconclusive {
                reason: InconclusiveReason::Budget {
                    budget: BudgetKind::ValidatorInputs
                }
            }
        );

        // The step budget reaches the oracles: input 3 loops 1000 times.
        let report = run(limits(4, 100), Cancellation::NEVER);
        assert_eq!(report.agreed_returns, 3);
        assert_eq!(report.paired_stops.step_budget, 1);

        let checks = Cell::new(0);
        let after_ten = || {
            checks.set(checks.get() + 1);
            checks.get() > 10
        };
        let report = run(limits(512, HARD_MAX_STEPS), Cancellation::new(&after_ten));
        assert_eq!(report.stop_reason, Some(StopReason::Cancelled));
        assert!(report.inputs_run > 0 && report.inputs_run < 10);
        assert_eq!(report.agreed_returns, report.inputs_run);
        assert!(matches!(report.validation, Validation::Tested { .. }));

        let report = run(limits(512, HARD_MAX_STEPS), Cancellation::new(&|| true));
        assert_eq!(report.inputs_run, 0);
        assert_eq!(
            report.validation,
            Validation::Inconclusive {
                reason: InconclusiveReason::Cancelled
            }
        );
    }

    #[test]
    fn oracle_failures_and_malformed_observations_stop_with_typed_diagnostics() {
        let bytes = reference_fixture();
        let program = Program::parse(&bytes).unwrap();
        let analysis = program.analyze(Cancellation::NEVER).unwrap();

        // State the fixture does not model is refused, not ignored.
        let input = |registers: Vec<RegisterInput>, memory: Vec<MemoryInput>| Input {
            index: 0,
            origin: InputOrigin::Supplied,
            registers,
            xmm: Vec::new(),
            memory,
        };
        let register = |register, value| RegisterInput { register, value };
        for refused in [
            input(vec![register(Gpr::R9, 1)], Vec::new()),
            input(vec![register(Gpr::Rcx, 1 << 32)], Vec::new()),
            input(
                vec![register(Gpr::Rdx, 1), register(Gpr::Rdx, 2)],
                Vec::new(),
            ),
            input(
                Vec::new(),
                vec![MemoryInput {
                    va: FIXTURE_SLOT_BASE + 14,
                    bytes: vec![0; 4],
                }],
            ),
            input(
                Vec::new(),
                vec![
                    MemoryInput {
                        va: FIXTURE_SLOT_BASE,
                        bytes: vec![0; 4],
                    },
                    MemoryInput {
                        va: FIXTURE_SLOT_BASE + 3,
                        bytes: vec![0; 2],
                    },
                ],
            ),
            Input {
                xmm: vec![XmmInput {
                    register: ir::Xmm::Xmm0,
                    low: 0,
                    high: 0,
                }],
                ..input(Vec::new(), Vec::new())
            },
        ] {
            assert!(
                matches!(
                    fixture_input(&refused),
                    Err(OracleError::UnsupportedInput { .. })
                ),
                "{refused:?}"
            );
        }
        let defaults = fixture_input(&input(
            Vec::new(),
            vec![MemoryInput {
                va: FIXTURE_SLOT_BASE + 9,
                bytes: vec![0xab, 0xcd],
            }],
        ))
        .unwrap();
        assert_eq!(
            defaults,
            fixture_vm::Input {
                addend: 0,
                count: 0,
                slots: [0, 0, 0xcd_ab00, 0],
            }
        );

        // A plan field the fixture cannot apply stops the comparison.
        let mut plan = FixtureOracle::plan(16);
        plan.fields.push(InputField {
            cell: StateCell::Register { register: Gpr::R9 },
            width: Width::W64,
            edges: Vec::new(),
            draw: Draw::Constant { value: 1 },
        });
        let report = compare(
            &mut FixtureOracle::lifted(&analysis.ir),
            &mut FixtureOracle::interpreter(&program),
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.inputs_run, 0);
        assert_eq!(report.stop_reason, Some(StopReason::Oracle));
        let [
            Diagnostic::OracleUnavailable {
                oracle,
                input: 0,
                reason,
            },
        ] = report.diagnostics.as_slice()
        else {
            panic!("{:?}", report.diagnostics);
        };
        assert_eq!(oracle, "fixture_vm.interpreter");
        assert!(reason.contains("R9"), "{reason}");
        assert!(matches!(
            report.validation,
            Validation::Inconclusive {
                reason: InconclusiveReason::Evaluator { .. }
            }
        ));

        // So does a probe it cannot read.
        let mut plan = FixtureOracle::plan(16);
        plan.probes.push(Probe {
            cell: StateCell::Register { register: Gpr::Rax },
            width: Width::W64,
        });
        let report = compare(
            &mut FixtureOracle::lifted(&analysis.ir),
            &mut FixtureOracle::interpreter(&program),
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(matches!(
            report.diagnostics.as_slice(),
            [Diagnostic::OracleUnavailable { .. }]
        ));

        // An unavailable oracle after some agreement keeps the claim, and the
        // stop says why the run is short.
        let plan = FixtureOracle::plan(3);
        let good = observation(closed_form(
            fixture_input(&input(vec![], vec![])).unwrap(),
            false,
        ));
        let mut subject = Scripted {
            info: modeled("subject"),
            results: vec![
                Ok(good.clone()),
                Err(OracleError::Unavailable {
                    reason: "no provider is configured".into(),
                }),
                Ok(good.clone()),
            ],
        };
        let mut reference = Scripted {
            info: modeled("reference"),
            results: vec![Ok(good.clone()); 3],
        };
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!((report.inputs_run, report.agreed_returns), (1, 1));
        assert_eq!(
            report.diagnostics,
            [Diagnostic::OracleUnavailable {
                oracle: "subject".into(),
                input: 1,
                reason: "the oracle is unavailable: no provider is configured".into(),
            }]
        );
        assert!(matches!(
            report.validation,
            Validation::Tested { inputs: 1, .. }
        ));

        // With nothing agreed first, an unavailable oracle means no validator.
        subject.results.swap(0, 1);
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(
            report.validation,
            Validation::Inconclusive {
                reason: InconclusiveReason::NoValidator
            }
        );

        // Observations that break the contract are caught, not trusted.
        for (malformed, needle) in [
            (
                Observation {
                    values: vec![1],
                    ..good.clone()
                },
                "1 values for 5 probes",
            ),
            (
                Observation {
                    values: vec![1 << 32, 0, 0, 0, 0],
                    ..good.clone()
                },
                "wider than W32",
            ),
            (
                Observation {
                    values: vec![1],
                    ..stopped(Stop::Unsupported { at: 0 })
                },
                "stopped run reported probe values",
            ),
        ] {
            let mut subject = Scripted {
                info: modeled("subject"),
                results: vec![Ok(malformed); 3],
            };
            let report = compare(
                &mut subject,
                &mut reference,
                &plan,
                &CompareLimits::default(),
                Cancellation::NEVER,
            )
            .unwrap();
            assert_eq!(report.inputs_run, 0);
            assert_eq!(report.stop_reason, Some(StopReason::Oracle));
            let [Diagnostic::MalformedObservation { reason, .. }] = report.diagnostics.as_slice()
            else {
                panic!("{:?}", report.diagnostics);
            };
            assert!(reason.contains(needle), "{reason}");
        }

        // Oracle-supplied strings are bounded.
        let long = "x".repeat(10 * MAX_MESSAGE_BYTES);
        let mut subject = Scripted {
            info: OracleInfo {
                name: "n".repeat(10 * MAX_NAME_BYTES),
                execution: ExecutionKind::Native {
                    place: "p".repeat(10 * MAX_NAME_BYTES),
                },
            },
            results: vec![
                Ok(stopped(Stop::Other {
                    at: None,
                    message: long.clone(),
                }));
                3
            ],
        };
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.subject.name.len(), MAX_NAME_BYTES);
        assert_eq!(
            report.subject.execution,
            ExecutionKind::Native {
                place: "p".repeat(MAX_NAME_BYTES)
            }
        );
        let Some(Diagnostic::Divergence { actual, .. }) = report.first_divergence() else {
            panic!("{:?}", report.diagnostics);
        };
        assert_eq!(
            actual.end,
            End::Stopped {
                stop: Stop::Other {
                    at: None,
                    message: "x".repeat(MAX_MESSAGE_BYTES),
                },
            }
        );
        assert_eq!(bounded("aé", 2), "a");
    }

    #[test]
    fn stops_pair_by_class_and_claims_follow_the_shared_labels() {
        use crate::ir::deobf::ClaimLabel;

        assert_eq!(
            Stop::from_eval_error(&EvalError::MissingInstruction(8)),
            Some(Stop::MissingCode { at: 8 })
        );
        assert_eq!(
            Stop::from_eval_error(&EvalError::UndefinedFlag("ZF")),
            Some(Stop::UndefinedFlag {
                at: None,
                flag: Some(FlagName::Zero),
            })
        );
        assert_eq!(Stop::from_eval_error(&EvalError::Cancelled), None);
        assert!(matches!(
            Stop::from_eval_error(&EvalError::DivideByZero(4)),
            Some(Stop::Other { at: None, .. })
        ));

        let undefined = |at, flag| Stop::UndefinedFlag { at, flag };
        let other = || Stop::Other {
            at: Some(4),
            message: "divide error".into(),
        };
        for (left, right, pairs) in [
            (
                Stop::MissingCode { at: 4 },
                Stop::MissingCode { at: 4 },
                true,
            ),
            (
                Stop::MissingCode { at: 4 },
                Stop::MissingCode { at: 8 },
                false,
            ),
            (
                Stop::Unsupported { at: 4 },
                Stop::MissingCode { at: 4 },
                false,
            ),
            (Stop::StepBudget { at: 0 }, Stop::StepBudget { at: 0 }, true),
            (
                undefined(Some(4), None),
                undefined(None, Some(FlagName::Zero)),
                true,
            ),
            (undefined(Some(4), None), undefined(Some(8), None), false),
            (
                undefined(None, Some(FlagName::Carry)),
                undefined(None, Some(FlagName::Zero)),
                false,
            ),
            (other(), other(), false),
        ] {
            assert_eq!(left.pairs_with(&right), pairs, "{left:?} {right:?}");
            assert_eq!(right.pairs_with(&left), pairs, "{right:?} {left:?}");
        }

        // Unclassified stops on both sides compare nothing; a return against
        // a stop is a termination divergence.
        let plan = FixtureOracle::plan(2);
        let good = observation(closed_form(
            fixture_vm::Input {
                addend: 0,
                count: 0,
                slots: [0; 4],
            },
            false,
        ));
        let mut subject = Scripted {
            info: modeled("subject"),
            results: vec![Ok(stopped(other())), Ok(stopped(other()))],
        };
        let mut reference = Scripted {
            info: modeled("reference"),
            results: vec![Ok(stopped(other())), Ok(good.clone())],
        };
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!((report.incomparable, report.divergences), (1, 1));
        let Validation::Rejected { divergence, .. } = &report.validation else {
            panic!("{:?}", report.validation);
        };
        assert_eq!(
            divergence,
            &Divergence {
                observable: Observable::Termination,
                expected: ObservedValue::Absent,
                actual: ObservedValue::Stopped {
                    va: Some(4),
                    message: "divide error".into(),
                },
                first_va: None,
            }
        );
        reference.results[1] = Ok(stopped(other()));
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.incomparable, 2);
        assert_eq!(
            report.validation,
            Validation::Inconclusive {
                reason: InconclusiveReason::NoComparableInputs
            }
        );

        // Paired stops alone are not a tested claim.
        let stop = || Ok(stopped(Stop::Unsupported { at: 0 }));
        subject.results = vec![stop(), stop()];
        reference.results = vec![stop(), stop()];
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.paired_stops.unsupported, 2);
        assert_eq!(report.validation.label(), ClaimLabel::Heuristic);

        // Return addresses are compared only when both sides report one.
        let returning = |return_address| Observation {
            end: End::Returned { return_address },
            ..good.clone()
        };
        subject.results = vec![Ok(returning(Some(0x40))), Ok(returning(None))];
        reference.results = vec![Ok(returning(Some(0x40))), Ok(returning(Some(0x80)))];
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.agreed_returns, 2);
        subject.results[1] = Ok(returning(Some(0x88)));
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        let Validation::Rejected { divergence, .. } = &report.validation else {
            panic!("{:?}", report.validation);
        };
        assert_eq!(divergence.observable, Observable::Termination);
        assert_eq!(
            divergence.actual,
            ObservedValue::Returned {
                return_address: 0x88
            }
        );

        // Agreement with a native side is observed, never tested (C4, A27).
        subject.results = vec![Ok(good.clone()), Ok(good.clone())];
        reference.results = subject.results.clone();
        reference.info.execution = ExecutionKind::Native {
            place: "windows_sandbox".into(),
        };
        let report = compare(
            &mut subject,
            &mut reference,
            &plan,
            &CompareLimits::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(
            report.validation,
            Validation::Observed {
                runs: 2,
                coverage: Coverage::default(),
            }
        );
        assert_eq!(report.validation.label(), ClaimLabel::Observed);
    }
}
