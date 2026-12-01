//! Versioned, deterministic report types of the deobfuscation pass manager.
//!
//! [`Validation`] is the one claim vocabulary of master-plan contract C4.
//! Every rewrite carries exactly one value, and users see the matching
//! [`ClaimLabel`]. The differential validator (`ir::evaluate::differential`),
//! T04's AST interpreter, T09 verdicts, and T12 claims all return or map onto
//! this type and never define their own.
//!
//! Reports contain no maps with unordered iteration, no timestamps, and no
//! host data, so two runs over the same input serialize to the same bytes.
//! The one exception is [`ProofMethod::Smt`], whose `millis` records solver
//! time when a solver is configured.

use crate::ir::simplify::{DispatcherReport, MbaReport, PredicateReport};
use crate::ir::{Gpr, Register, Source, Width, Xmm, simplify};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Schema of [`DeobfuscationReport`].
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Schema of [`PipelineSpec`].
pub const PIPELINE_SCHEMA_VERSION: u32 = 1;

/// Hard pipeline limits (spec section 4.8). A [`PipelineSpec`] may lower them
/// and never raise them.
pub const MAX_ROUNDS: u32 = 4;
pub const MAX_PASS_RUNS: u32 = 32;
pub const MAX_VALIDATOR_INPUTS: u32 = 512;
pub const MAX_STEPS_PER_INPUT: u32 = 20_000;
pub const MAX_BISECTION_CHECKS: u32 = 16;

/// Size limits on a [`PipelineSpec`], checked by [`PipelineSpec::validate`].
pub const MAX_SPEC_PASSES: usize = 32;
pub const MAX_PASS_PARAMETERS: usize = 32;
pub const MAX_ASSUMPTIONS: usize = 64;
const MAX_NAME_BYTES: usize = 64;
const MAX_NOTE_BYTES: usize = 1024;

/// The evidence behind one rewrite (contract C4). Only `Proved` rewrites are
/// applied by default (decision B1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Validation {
    /// The rewrite holds for every input.
    Proved { method: ProofMethod },
    /// Original and rewritten code agreed on `inputs` generated inputs.
    Tested {
        inputs: u32,
        seed: u64,
        coverage: Coverage,
    },
    /// Original and rewritten code agreed on `runs` recorded real runs
    /// (T08 traces). Emulation results are not `Observed` (decision A27).
    Observed { runs: u32, coverage: Coverage },
    /// An input on which the original and rewritten code differ.
    Rejected {
        counterexample: Input,
        divergence: Divergence,
    },
    /// No claim could be checked. Never shown as tested.
    Inconclusive { reason: InconclusiveReason },
}

impl Validation {
    pub const fn is_proved(&self) -> bool {
        matches!(self, Self::Proved { .. })
    }

    pub const fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected { .. })
    }

    /// The label users see for this value (contract C4). An inconclusive
    /// check gives no evidence beyond the pass's own pattern, so it is shown
    /// as heuristic.
    pub const fn label(&self) -> ClaimLabel {
        match self {
            Self::Proved { .. } => ClaimLabel::Proved,
            Self::Tested { .. } => ClaimLabel::Tested,
            Self::Observed { .. } => ClaimLabel::Observed,
            Self::Rejected { .. } => ClaimLabel::Rejected,
            Self::Inconclusive { .. } => ClaimLabel::Heuristic,
        }
    }

    /// Validator inputs this check consumed, for the pipeline budget. A
    /// rejection consumed every input up to and including its counterexample.
    pub fn inputs_run(&self) -> u32 {
        match self {
            Self::Tested { inputs, .. } => *inputs,
            Self::Rejected { counterexample, .. } => counterexample.index.saturating_add(1),
            Self::Proved { .. } | Self::Observed { .. } | Self::Inconclusive { .. } => 0,
        }
    }

    /// One line for reports and UIs, for example `tested on 16 inputs (seed 0x2a)`.
    pub fn summary(&self) -> String {
        match self {
            Self::Proved { method } => format!("proved ({})", method.name()),
            Self::Tested { inputs, seed, .. } => {
                format!("tested on {inputs} inputs (seed {seed:#x})")
            }
            Self::Observed { runs, .. } => format!("observed on {runs} runs"),
            Self::Rejected {
                counterexample,
                divergence,
            } => format!(
                "rejected (input {}: {})",
                counterexample.index,
                divergence.observable.name()
            ),
            Self::Inconclusive { .. } => "heuristic".into(),
        }
    }
}

/// The five user-facing claim labels of contract C4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimLabel {
    Proved,
    Tested,
    Observed,
    Heuristic,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProofMethod {
    /// The pass derived the result from facts it proved while matching.
    Constructive,
    /// Linear MBA equivalence on all 1-bit points (Zhou et al., 2007).
    OneBitTheorem,
    /// Every input of `width` bits was evaluated.
    Exhaustive { width: u8 },
    /// An external SMT solver proved equivalence (through T09).
    Smt { solver: String, millis: u32 },
}

impl ProofMethod {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Constructive => "constructive",
            Self::OneBitTheorem => "1-bit theorem",
            Self::Exhaustive { .. } => "exhaustive",
            Self::Smt { .. } => "SMT",
        }
    }
}

/// How much of the checked code the inputs or runs exercised.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Branch directions (branch VA, taken or not) that at least one input took.
    pub branch_directions: u32,
    /// Twice the number of conditional branches in the checked code.
    pub total_branch_directions: u32,
    /// Distinct instructions executed, when a step observer was available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<u32>,
    /// Instructions in the checked code.
    pub total_instructions: u32,
}

/// One concrete input. Registers and memory not listed keep the validator's
/// documented defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// Position of this input in the plan that produced it.
    pub index: u32,
    pub origin: InputOrigin,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registers: Vec<RegisterInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xmm: Vec<XmmInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<MemoryInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputOrigin {
    /// A boundary value such as 0, 1, -1, or a sign bit.
    Boundary,
    /// An immediate harvested from the function's comparisons, or one off it.
    Harvested,
    /// A value drawn from the recorded seed.
    Seeded,
    /// A state recorded in a trace.
    Trace,
    /// A value the caller supplied directly.
    Supplied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterInput {
    pub register: Gpr,
    pub value: u64,
}

/// A 128-bit XMM value split into little-endian halves, which keeps JSON
/// numbers within 64 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmmInput {
    pub register: Xmm,
    pub low: u64,
    pub high: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInput {
    pub va: u64,
    pub bytes: Vec<u8>,
}

/// The first observable difference between the original (`expected`) and the
/// rewritten (`actual`) code on the counterexample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Divergence {
    pub observable: Observable,
    pub expected: ObservedValue,
    pub actual: ObservedValue,
    /// Where the rewritten code first left the original's behavior, when a
    /// step observer could tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_va: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Observable {
    Register {
        register: Gpr,
    },
    Xmm {
        register: Xmm,
    },
    Flag {
        flag: FlagName,
    },
    /// Memory at or above the final RSP, starting at `va`.
    Memory {
        va: u64,
    },
    /// The call event at this position in the ordered event list.
    CallEvent {
        index: u32,
    },
    /// Direction flag seen by the callee before a modeled external call.
    CallDirection {
        index: u32,
    },
    /// Argument bytes of the call event at position `index`, from byte
    /// `offset` of its argument list. The list is laid out as the callee
    /// sees it: RCX, RDX, R8 and R9 at offsets 0, 8, 16 and 24, then the stack
    /// arguments from offset 32 (argument five), each little-endian. It names
    /// a difference that the event's leading `arguments` cannot show, such as
    /// one in a 32-bit stack argument. Serialized with kind
    /// `call_argument_bytes` (added by T03-P2b).
    CallArgumentBytes {
        index: u32,
        offset: u32,
    },
    /// Vector argument register `register` (XMM0 to XMM3) of the call event
    /// at position `index`, compared on the bits the original defined. It
    /// names a difference only there, once the target and the integer and
    /// stack argument bytes agree. Serialized with kind `call_xmm_argument`
    /// (added by T03-P2b-xmm).
    CallXmmArgument {
        index: u32,
        register: Xmm,
    },
    /// How execution ended: a return, or a stop with an evaluator error.
    Termination,
}

impl Observable {
    pub fn name(&self) -> String {
        match self {
            Self::Register { register } => format!("{register:?}").to_lowercase(),
            Self::Xmm { register } => format!("{register:?}").to_lowercase(),
            Self::Flag { flag } => flag.mnemonic().into(),
            Self::Memory { va } => format!("memory at {va:#x}"),
            Self::CallEvent { index } => format!("call event {index}"),
            Self::CallDirection { index } => format!("call event {index} DF"),
            Self::CallArgumentBytes { index, offset } => {
                format!("call event {index} argument byte {offset}")
            }
            Self::CallXmmArgument { index, register } => {
                format!("call event {index} {register:?}").to_lowercase()
            }
            Self::Termination => "termination".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservedValue {
    Bits {
        bits: u64,
    },
    Vector {
        low: u64,
        high: u64,
    },
    Bytes {
        bytes: Vec<u8>,
    },
    Flag {
        value: Option<bool>,
    },
    Call {
        va: u64,
        target: u64,
        arguments: Vec<u64>,
    },
    Returned {
        return_address: u64,
    },
    /// Execution stopped with this evaluator message.
    Stopped {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        va: Option<u64>,
        message: String,
    },
    /// The other side has this observable and this side does not.
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagName {
    Carry,
    Parity,
    Auxiliary,
    Zero,
    Sign,
    Overflow,
    Direction,
}

impl FlagName {
    pub const ALL: [Self; 7] = [
        Self::Carry,
        Self::Parity,
        Self::Auxiliary,
        Self::Zero,
        Self::Sign,
        Self::Overflow,
        Self::Direction,
    ];

    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Carry => "CF",
            Self::Parity => "PF",
            Self::Auxiliary => "AF",
            Self::Zero => "ZF",
            Self::Sign => "SF",
            Self::Overflow => "OF",
            Self::Direction => "DF",
        }
    }

    /// Parses the names `ir::evaluate::EvalError::UndefinedFlag` uses.
    pub fn from_mnemonic(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|flag| flag.mnemonic() == name)
    }
}

/// Why a check could not produce a claim (spec section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InconclusiveReason {
    /// No validator was configured for this target.
    NoValidator,
    /// An `Unknown` or otherwise unmodeled operation ran.
    UnsupportedOperation { va: u64 },
    /// A branch or conditional read a flag the model leaves undefined.
    UndefinedFlag { flag: FlagName },
    /// The code read a register no input defines: a missing live-in.
    UninitializedRegister { register: Register },
    /// The code read memory no input defines.
    UninitializedMemory { va: u64 },
    /// An unmodeled call to a target outside the function.
    ExternalCall { va: u64 },
    /// A call whose target is inside the function, such as `call $+5`.
    IntraFunctionCall { va: u64 },
    /// A return whose popped value is not the modeled caller's return address.
    NonFrameReturn { va: u64 },
    /// Overlapping instruction spans that the evaluator cannot index.
    OverlappingSpans { va: u64 },
    /// An indirect transfer without a verified target.
    UnresolvedTransfer { va: u64 },
    /// A budget stopped the check.
    Budget { budget: BudgetKind },
    /// The original code stopped on every input, so nothing was compared.
    NoComparableInputs,
    /// The rewritten target could not be built from the pass's edits.
    InvalidEdits { message: String },
    /// The check was canceled.
    Cancelled,
    /// Any other evaluator stop, with its message.
    Evaluator { message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKind {
    Rounds,
    PassRuns,
    ValidatorInputs,
    Steps,
    BisectionChecks,
    Memory,
    Calls,
    ProofVisits,
    Instructions,
    RepeatedBytes,
}

impl BudgetKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rounds => "round",
            Self::PassRuns => "pass-run",
            Self::ValidatorInputs => "validator-input",
            Self::Steps => "step",
            Self::BisectionChecks => "bisection-check",
            Self::Memory => "memory",
            Self::Calls => "call",
            Self::ProofVisits => "proof-visit",
            Self::Instructions => "instruction",
            Self::RepeatedBytes => "repeated-byte",
        }
    }
}

/// Which rewrites the manager applies (decision B1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyPolicy {
    /// Apply only proved rewrites. Tested and observed ones become suggestions.
    #[default]
    ProvedOnly,
    /// Also apply tested and observed rewrites, keeping their labels. Never
    /// selected implicitly: callers must name [`ApplyPolicy::AGGRESSIVE_WARNING`]
    /// to the analyst first.
    Aggressive,
}

impl ApplyPolicy {
    pub const AGGRESSIVE_WARNING: &'static str = "Not recommended: Aggressive mode applies rewrites that were tested or observed but not proved, so the output may contain unvalidated rewrites.";

    pub const fn admits(self, validation: &Validation) -> bool {
        match self {
            Self::ProvedOnly => validation.is_proved(),
            Self::Aggressive => matches!(
                validation,
                Validation::Proved { .. } | Validation::Tested { .. } | Validation::Observed { .. }
            ),
        }
    }

    pub const fn is_recommended(self) -> bool {
        matches!(self, Self::ProvedOnly)
    }
}

/// Pipeline limits. Each field is at most its `MAX_*` constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Budgets {
    pub max_rounds: u32,
    pub max_pass_runs: u32,
    pub max_validator_inputs: u32,
    /// Passed to the validator a caller builds for this spec.
    pub max_steps_per_input: u32,
    /// Validator calls per rejected pass run, after the first check.
    pub max_bisection_checks: u32,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            max_rounds: MAX_ROUNDS,
            max_pass_runs: MAX_PASS_RUNS,
            max_validator_inputs: MAX_VALIDATOR_INPUTS,
            max_steps_per_input: MAX_STEPS_PER_INPUT,
            max_bisection_checks: MAX_BISECTION_CHECKS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    #[error("unsupported pipeline schema version {0}")]
    Schema(u32),
    #[error("a pipeline lists at most {MAX_SPEC_PASSES} passes")]
    TooManyPasses,
    #[error("pass id {0:?} is empty, too long, or not printable ASCII")]
    PassId(String),
    #[error("pass {0:?} has too many or oversized parameters")]
    Parameters(String),
    #[error("budget {field} is {value}, outside 1..={limit}")]
    Budget {
        field: &'static str,
        value: u32,
        limit: u32,
    },
    #[error("a pipeline lists at most {MAX_ASSUMPTIONS} assumptions")]
    TooManyAssumptions,
    #[error("assumption {0} is duplicated or its note is too long")]
    Assumption(u32),
}

/// A versioned pipeline: pass ids, parameters, budgets, policy, and analyst
/// assumptions. Built-in specs stand in for the legacy CLI flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineSpec {
    pub schema_version: u32,
    pub passes: Vec<PassSpec>,
    #[serde(default)]
    pub budgets: Budgets,
    #[serde(default)]
    pub policy: ApplyPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<Assumption>,
}

impl PipelineSpec {
    pub fn new(pass_ids: &[&str]) -> Self {
        Self {
            schema_version: PIPELINE_SCHEMA_VERSION,
            passes: pass_ids.iter().map(|&id| PassSpec::new(id)).collect(),
            budgets: Budgets::default(),
            policy: ApplyPolicy::ProvedOnly,
            assumptions: Vec::new(),
        }
    }

    /// The legacy flag set as a spec, in today's pass order: dispatchers,
    /// predicates, then MBA. String recovery is not a pass.
    pub fn from_options(options: simplify::Options) -> Self {
        let ids: Vec<&str> = [
            (options.dispatchers, super::passes::DISPATCHERS_ID),
            (options.predicates, super::passes::PREDICATES_ID),
            (options.mba, super::passes::MBA_ID),
        ]
        .into_iter()
        .filter_map(|(enabled, id)| enabled.then_some(id))
        .collect();
        Self::new(&ids)
    }

    /// Every built-in native pass, in today's order.
    pub fn native_default() -> Self {
        Self::from_options(simplify::Options {
            predicates: true,
            dispatchers: true,
            mba: true,
            strings: false,
        })
    }

    pub fn validate(&self) -> Result<(), SpecError> {
        if self.schema_version != PIPELINE_SCHEMA_VERSION {
            return Err(SpecError::Schema(self.schema_version));
        }
        if self.passes.len() > MAX_SPEC_PASSES {
            return Err(SpecError::TooManyPasses);
        }
        for pass in &self.passes {
            if !valid_name(&pass.id) {
                return Err(SpecError::PassId(pass.id.clone()));
            }
            if pass.parameters.len() > MAX_PASS_PARAMETERS
                || pass.parameters.keys().any(|key| !valid_name(key))
            {
                return Err(SpecError::Parameters(pass.id.clone()));
            }
        }
        let budgets = self.budgets;
        for (field, value, limit) in [
            ("max_rounds", budgets.max_rounds, MAX_ROUNDS),
            ("max_pass_runs", budgets.max_pass_runs, MAX_PASS_RUNS),
            (
                "max_validator_inputs",
                budgets.max_validator_inputs,
                MAX_VALIDATOR_INPUTS,
            ),
            (
                "max_steps_per_input",
                budgets.max_steps_per_input,
                MAX_STEPS_PER_INPUT,
            ),
            (
                "max_bisection_checks",
                budgets.max_bisection_checks,
                MAX_BISECTION_CHECKS,
            ),
        ] {
            if value == 0 || value > limit {
                return Err(SpecError::Budget {
                    field,
                    value,
                    limit,
                });
            }
        }
        if self.assumptions.len() > MAX_ASSUMPTIONS {
            return Err(SpecError::TooManyAssumptions);
        }
        let mut ids = BTreeSet::new();
        for assumption in &self.assumptions {
            if !ids.insert(assumption.id) || assumption.note.len() > MAX_NOTE_BYTES {
                return Err(SpecError::Assumption(assumption.id.0));
            }
        }
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.bytes().all(|byte| byte.is_ascii_graphic())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassSpec {
    pub id: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parameters: BTreeMap<String, serde_json::Value>,
}

impl PassSpec {
    pub fn new(id: &str) -> Self {
        Self {
            id: id.into(),
            enabled: true,
            parameters: BTreeMap::new(),
        }
    }
}

const fn enabled_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AssumptionId(pub u32);

/// An analyst-supplied fact. Every rewrite that relies on it lists its id in
/// [`ChangeEvidence::depends_on`]. Until T11-M1 it lives only in the spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assumption {
    pub id: AssumptionId,
    pub location: AssumedLocation,
    pub value: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AssumedLocation {
    /// A little-endian memory cell at a fixed VA, for the whole function.
    Memory { va: u64, width: Width },
    /// A register value just before the instruction at `at_va`.
    Register { at_va: u64, register: Register },
}

/// The outcome of one pipeline run (spec section 4.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeobfuscationReport {
    pub schema_version: u32,
    pub pipeline: PipelineSpec,
    pub policy: ApplyPolicy,
    /// Rounds started, including the final round that changed nothing.
    pub rounds: u32,
    pub records: Vec<PassRecord>,
    pub status: ReportStatus,
    pub budgets_used: BudgetsUsed,
}

impl DeobfuscationReport {
    /// Changes applied to the normalized output, in application order.
    pub fn applied(&self) -> impl Iterator<Item = &ChangeEvidence> {
        self.records.iter().flat_map(|record| &record.changes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReportStatus {
    Complete,
    /// The run stopped early or left work unchecked. The normalized output
    /// is the last accepted state and is still valid.
    Partial {
        reasons: Vec<PartialReason>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PartialReason {
    BudgetExhausted { budget: BudgetKind },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetsUsed {
    pub rounds: u32,
    pub pass_runs: u32,
    pub validator_calls: u32,
    pub validator_inputs: u32,
    pub bisection_checks: u32,
}

/// One pass run in one round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassRecord {
    pub pass_id: String,
    pub pass_version: u32,
    pub round: u32,
    pub outcome: PassOutcome,
    /// Applied changes, and annotations that change nothing.
    pub changes: Vec<ChangeEvidence>,
    /// Changes the validator did not reject that the policy does not apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<ChangeEvidence>,
    /// Changes withheld because validation rejected them, or because the
    /// bisection or validator budget ran out before they were checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<ChangeEvidence>,
    /// The validator's check of the applied set, recorded next to each proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spot_check: Option<Validation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub payload: PassPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PassOutcome {
    /// At least one change was applied.
    Applied,
    /// The pass produced evidence only, such as rendering annotations.
    Annotated,
    NoChange,
    /// `message` is the code's message, or the legacy pass text it came from.
    Skipped {
        reason: SkipReason,
        message: String,
    },
    /// Nothing was applied; every change is a suggestion under the policy.
    Suggested,
    /// Nothing was applied; validation rejected every change.
    Rejected {
        validation: Validation,
    },
    /// The pass returned edits the target could not apply, or malformed evidence.
    InvalidOutput {
        message: String,
    },
}

/// Evidence for one change. T17 scores passes on `sources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEvidence {
    pub kind: ChangeKind,
    /// Original instruction spans of the rewritten site.
    pub sources: Vec<Source>,
    /// Stable rule name, such as `predicates.identical_register_operands`.
    pub rule: String,
    pub validation: Validation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<AssumptionId>,
    /// Positions, in the pass run's edit list, of the edits that carry out
    /// this change. Empty for annotations. Edits no change names are support
    /// edits (such as `Prune`) that apply with any accepted change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edits: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A conditional branch with a proved outcome became a jump.
    BranchResolved,
    /// A jump into a dispatcher now goes straight to its case.
    DispatcherShortcut,
    /// Code that no longer has a path from the entry was removed.
    UnreachableRemoved,
    /// An expression has a simpler proved form, shown without changing code.
    ExpressionAnnotated,
    /// One operation was replaced.
    OperationReplaced,
    /// One operation became a no-op.
    OperationRemoved,
}

/// Coded skip reasons (spec section 4.7). [`SkipReason::message`] keeps the
/// text of the legacy `skipped: Option<String>` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipReason {
    Disabled,
    UnsupportedIr,
    ExceptionEdges,
    IndirectFlow,
    OverlappingDecodings,
    UnverifiedEntry,
    UnknownEffects {
        count: u32,
        first_va: u64,
        mnemonics: Vec<String>,
    },
    CallsInGraph {
        count: u32,
        first_va: u64,
    },
    UnresolvedFlow,
    BudgetExhausted {
        budget: BudgetKind,
    },
    /// The pass's result cannot be expressed as edits of this target.
    Unrepresentable,
    Other {
        message: String,
    },
}

impl SkipReason {
    pub fn message(&self) -> String {
        match self {
            Self::Disabled => "The pass is disabled in this pipeline.".into(),
            Self::UnsupportedIr => "Unsupported IR version or instruction span.".into(),
            Self::ExceptionEdges => {
                "This pass requires control flow without exception edges.".into()
            }
            Self::IndirectFlow => "This pass requires direct control flow.".into(),
            Self::OverlappingDecodings | Self::UnverifiedEntry => {
                "Function entry or instruction boundaries could not be verified.".into()
            }
            Self::UnknownEffects { .. } | Self::CallsInGraph { .. } | Self::UnresolvedFlow => {
                "The reachable function has calls, unsupported effects, or unresolved control flow."
                    .into()
            }
            Self::BudgetExhausted { budget } => {
                format!("The {} budget was exhausted.", budget.name())
            }
            Self::Unrepresentable => {
                "The pass result cannot be expressed as edits of this target.".into()
            }
            Self::Other { message } => message.clone(),
        }
    }
}

/// The pass's own report, kept in full for existing consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PassPayload {
    None,
    Predicates { report: PredicateReport },
    Dispatchers { report: DispatcherReport },
    Mba { report: MbaReport },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::RegisterPart;

    #[test]
    fn a_minimal_spec_takes_the_safe_defaults() {
        let spec: PipelineSpec =
            serde_json::from_str(r#"{"schema_version":1,"passes":[{"id":"predicates.constant"}]}"#)
                .unwrap();
        assert_eq!(spec, PipelineSpec::new(&["predicates.constant"]));
        assert_eq!(spec.policy, ApplyPolicy::ProvedOnly);
        assert!(spec.passes[0].enabled);
        assert_eq!(spec.budgets.max_rounds, 4);
        assert_eq!(spec.budgets.max_validator_inputs, 512);
        assert_eq!(spec.validate(), Ok(()));
        assert_eq!(
            serde_json::to_string(&spec).unwrap(),
            r#"{"schema_version":1,"passes":[{"id":"predicates.constant","enabled":true}],"budgets":{"max_rounds":4,"max_pass_runs":32,"max_validator_inputs":512,"max_steps_per_input":20000,"max_bisection_checks":16},"policy":"proved_only"}"#
        );
    }

    #[test]
    fn validation_refuses_specs_past_the_hard_limits() {
        let base = PipelineSpec::native_default();
        let mut spec = base.clone();
        spec.budgets.max_rounds = MAX_ROUNDS + 1;
        assert_eq!(
            spec.validate(),
            Err(SpecError::Budget {
                field: "max_rounds",
                value: 5,
                limit: 4
            })
        );
        spec = base.clone();
        spec.budgets.max_bisection_checks = 0;
        assert!(matches!(spec.validate(), Err(SpecError::Budget { .. })));
        spec = base.clone();
        spec.schema_version = 2;
        assert_eq!(spec.validate(), Err(SpecError::Schema(2)));
        spec = base.clone();
        spec.passes[0].id = "two words".into();
        assert!(matches!(spec.validate(), Err(SpecError::PassId(_))));
        spec = base.clone();
        spec.passes = vec![PassSpec::new("mba.fixed"); MAX_SPEC_PASSES + 1];
        assert_eq!(spec.validate(), Err(SpecError::TooManyPasses));
        spec = base.clone();
        spec.passes[0]
            .parameters
            .insert(String::new(), serde_json::Value::Null);
        assert!(matches!(spec.validate(), Err(SpecError::Parameters(_))));
        let assumption = Assumption {
            id: AssumptionId(3),
            location: AssumedLocation::Register {
                at_va: 0x1000,
                register: Register {
                    parent: Gpr::Rbx,
                    part: RegisterPart::Full64,
                },
            },
            value: 0,
            note: "global G is 0".into(),
        };
        spec = base;
        spec.assumptions = vec![assumption.clone(), assumption];
        assert_eq!(spec.validate(), Err(SpecError::Assumption(3)));
    }

    #[test]
    fn legacy_flags_map_to_built_in_specs_in_todays_order() {
        let ids = |spec: PipelineSpec| -> Vec<String> {
            spec.passes.into_iter().map(|pass| pass.id).collect()
        };
        assert_eq!(
            ids(PipelineSpec::native_default()),
            ["dispatchers.shortcut", "predicates.constant", "mba.fixed"]
        );
        assert_eq!(
            ids(PipelineSpec::from_options(simplify::Options {
                predicates: true,
                mba: true,
                ..Default::default()
            })),
            ["predicates.constant", "mba.fixed"]
        );
        assert!(ids(PipelineSpec::from_options(simplify::Options::default())).is_empty());
    }

    #[test]
    fn claims_serialize_with_stable_tags_and_labels() {
        let tested = Validation::Tested {
            inputs: 16,
            seed: 42,
            coverage: Coverage {
                branch_directions: 3,
                total_branch_directions: 4,
                instructions: None,
                total_instructions: 9,
            },
        };
        assert_eq!(
            serde_json::to_string(&tested).unwrap(),
            r#"{"kind":"tested","inputs":16,"seed":42,"coverage":{"branch_directions":3,"total_branch_directions":4,"total_instructions":9}}"#
        );
        assert_eq!(tested.summary(), "tested on 16 inputs (seed 0x2a)");
        let smt = Validation::Proved {
            method: ProofMethod::Smt {
                solver: "z3".into(),
                millis: 12,
            },
        };
        assert_eq!(
            serde_json::to_string(&smt).unwrap(),
            r#"{"kind":"proved","method":{"kind":"smt","solver":"z3","millis":12}}"#
        );
        let rejected = Validation::Rejected {
            counterexample: Input {
                index: 5,
                origin: InputOrigin::Harvested,
                registers: vec![RegisterInput {
                    register: Gpr::Rcx,
                    value: 0x10,
                }],
                xmm: vec![XmmInput {
                    register: Xmm::Xmm0,
                    low: 1,
                    high: u64::MAX,
                }],
                memory: vec![MemoryInput {
                    va: 0x2000,
                    bytes: vec![1, 2],
                }],
            },
            divergence: Divergence {
                observable: Observable::Flag {
                    flag: FlagName::Zero,
                },
                expected: ObservedValue::Flag { value: Some(true) },
                actual: ObservedValue::Flag { value: None },
                first_va: Some(0x1004),
            },
        };
        let text = serde_json::to_string(&rejected).unwrap();
        assert_eq!(serde_json::from_str::<Validation>(&text).unwrap(), rejected);
        assert_eq!(rejected.inputs_run(), 6);
        assert_eq!(rejected.summary(), "rejected (input 5: ZF)");
        let inconclusive = Validation::Inconclusive {
            reason: InconclusiveReason::UndefinedFlag {
                flag: FlagName::from_mnemonic("ZF").unwrap(),
            },
        };
        assert_eq!(
            serde_json::to_string(&inconclusive).unwrap(),
            r#"{"kind":"inconclusive","reason":{"kind":"undefined_flag","flag":"zero"}}"#
        );
        assert_eq!(FlagName::from_mnemonic("XF"), None);

        let labels: Vec<_> = [&smt, &tested, &rejected, &inconclusive]
            .into_iter()
            .map(Validation::label)
            .collect();
        assert_eq!(
            labels,
            [
                ClaimLabel::Proved,
                ClaimLabel::Tested,
                ClaimLabel::Rejected,
                ClaimLabel::Heuristic
            ]
        );
        for (policy, admitted) in [
            (ApplyPolicy::ProvedOnly, [true, false, false, false]),
            (ApplyPolicy::Aggressive, [true, true, false, false]),
        ] {
            let actual = [&smt, &tested, &rejected, &inconclusive].map(|v| policy.admits(v));
            assert_eq!(actual, admitted, "{policy:?}");
        }
        assert!(!ApplyPolicy::Aggressive.is_recommended());
        assert!(ApplyPolicy::AGGRESSIVE_WARNING.starts_with("Not recommended"));
    }

    #[test]
    fn skip_codes_keep_the_legacy_messages() {
        assert_eq!(
            SkipReason::OverlappingDecodings.message(),
            "Function entry or instruction boundaries could not be verified."
        );
        assert_eq!(
            SkipReason::CallsInGraph {
                count: 2,
                first_va: 0
            }
            .message(),
            "The reachable function has calls, unsupported effects, or unresolved control flow."
        );
        assert_eq!(
            SkipReason::BudgetExhausted {
                budget: BudgetKind::BisectionChecks
            }
            .message(),
            "The bisection-check budget was exhausted."
        );
        assert_eq!(
            serde_json::to_string(&SkipReason::UnknownEffects {
                count: 1,
                first_va: 16,
                mnemonics: vec!["int3".into()],
            })
            .unwrap(),
            r#"{"kind":"unknown_effects","count":1,"first_va":16,"mnemonics":["int3"]}"#
        );
    }
}
