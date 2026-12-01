//! The pass manager (spec section 4.2). It runs a [`PipelineSpec`] to a
//! fixpoint over any [`PassTarget`], checks every candidate with a
//! [`Validator`], bisects rejected edit sets, and applies changes under the
//! spec's [`ApplyPolicy`].
//!
//! Per pass run: the pass proposes edits and evidence; the manager builds the
//! candidate and has the validator check it against the current target. A
//! constructive proof is still spot-checked, and only a `Rejected` check
//! blocks it. A rejected candidate is bisected over its changes within the
//! bisection budget, and the largest passing subset found is kept. Each
//! change keeps its own claim, combined with the validator's check: a
//! rejection or a proof from either side decides, a pass's own `Tested` or
//! `Observed` claim otherwise stands, and a change with no claim of its own
//! takes the check's label. Changes are applied only when the policy admits
//! that combined claim; otherwise they are suggestions.

use super::report::{
    Assumption, BudgetKind, Budgets, BudgetsUsed, ChangeEvidence, ChangeKind, DeobfuscationReport,
    InconclusiveReason, PartialReason, PassOutcome, PassPayload, PassRecord, PassSpec,
    PipelineSpec, ProofMethod, REPORT_SCHEMA_VERSION, ReportStatus, SkipReason, SpecError,
    Validation,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::Source;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Limits on one pass run's output, checked before any edit is applied.
pub const MAX_PASS_EDITS: usize = 32_768;
pub const MAX_PASS_EVIDENCE: usize = 16_384;
/// Edit positions named across all changes of one pass run.
pub const MAX_PASS_EDIT_REFERENCES: usize = 2 * MAX_PASS_EDITS;
const MAX_NOTES: usize = 16;
const MAX_NOTE_CHARS: usize = 256;

/// Something passes rewrite: `ir::Function` today; T03's `Graph`, T04's
/// `FunctionAst`, and `ir2::Function` later.
pub trait PassTarget: Clone + PartialEq {
    type Edit: Clone;

    /// Builds a new target with `edits` applied. The receiver is unchanged.
    fn apply(&self, edits: &[Self::Edit]) -> Result<Self, EditError>;

    /// Original spans present in `self` and absent from `after`, which the
    /// manager reports as removed code.
    fn removed(&self, _after: &Self) -> Vec<Source> {
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("no instruction at {0:#x}")]
    MissingInstruction(u64),
    #[error("the entry {0:#x} is not an instruction of the target")]
    MissingEntry(u64),
    #[error("a pass run may apply at most {0} edits")]
    TooManyEdits(usize),
    #[error("the target exceeds the {0}-instruction limit")]
    TooLarge(usize),
    #[error("unsupported IR schema version {0}")]
    UnsupportedSchema(u32),
    #[error("a shortcut for the jump at {0:#x} already exists")]
    DuplicateShortcut(u64),
    #[error("the shortcut at {0:#x} lists too many reads")]
    TooManyShortcutReads(u64),
    #[error("{0}")]
    Invalid(&'static str),
}

pub trait Pass<T: PassTarget> {
    /// Stable id, such as `predicates.constant`.
    fn id(&self) -> &'static str;
    fn version(&self) -> u32;
    /// A cheap check run before every pass run. A skip is recorded and costs
    /// no pass-run budget.
    fn preconditions(&self, target: &T) -> Result<(), SkipReason>;
    fn run(
        &self,
        target: &T,
        ctx: &mut PassContext<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<PassOutput<T>, Cancelled>;
}

/// What one pass run proposes. Each change in `evidence` names the edits that
/// carry it out; a change that names none is an annotation. Edits that no
/// change names are support edits, applied with any accepted change.
pub struct PassOutput<T: PassTarget> {
    pub edits: Vec<T::Edit>,
    pub evidence: Vec<ChangeEvidence>,
    pub payload: PassPayload,
    /// Set when the pass found at run time that it cannot work on the target.
    /// Edits and evidence are then ignored.
    pub skipped: Option<Skipped>,
}

impl<T: PassTarget> PassOutput<T> {
    pub fn unchanged(payload: PassPayload) -> Self {
        Self {
            edits: Vec::new(),
            evidence: Vec::new(),
            payload,
            skipped: None,
        }
    }

    pub fn skipped(reason: SkipReason, message: String, payload: PassPayload) -> Self {
        Self {
            skipped: Some(Skipped { reason, message }),
            ..Self::unchanged(payload)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub reason: SkipReason,
    pub message: String,
}

/// What a validator compares (spec section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The whole function from its entry, with Win64 inputs.
    Function,
    /// The single-entry region `[start_va, end_va)` with fresh live-in values.
    Region { start_va: u64, end_va: u64 },
}

/// Checks a candidate against the target it was built from. A validator
/// never proves more than it ran: generated inputs give `Tested`, a stop
/// gives `Inconclusive`.
pub trait Validator<T> {
    fn check(&self, before: &T, after: &T, scope: Scope, cancel: Cancellation<'_>) -> Validation;
}

/// The validator for runs that have none configured. Proved changes still
/// apply under [`ApplyPolicy::ProvedOnly`]; nothing else does.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoValidator;

impl<T> Validator<T> for NoValidator {
    fn check(&self, _: &T, _: &T, _: Scope, _: Cancellation<'_>) -> Validation {
        Validation::Inconclusive {
            reason: InconclusiveReason::NoValidator,
        }
    }
}

/// Per-run inputs to a pass.
pub struct PassContext<'a> {
    round: u32,
    parameters: &'a BTreeMap<String, serde_json::Value>,
    assumptions: &'a [Assumption],
    notes: Vec<String>,
}

impl<'a> PassContext<'a> {
    pub fn new(
        round: u32,
        parameters: &'a BTreeMap<String, serde_json::Value>,
        assumptions: &'a [Assumption],
    ) -> Self {
        Self {
            round,
            parameters,
            assumptions,
            notes: Vec::new(),
        }
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn parameter(&self, name: &str) -> Option<&serde_json::Value> {
        self.parameters.get(name)
    }

    pub fn assumptions(&self) -> &[Assumption] {
        self.assumptions
    }

    /// Adds a note to the pass record. Notes past the limit are dropped and
    /// long notes are truncated.
    pub fn note(&mut self, text: &str) {
        if self.notes.len() < MAX_NOTES {
            self.notes.push(text.chars().take(MAX_NOTE_CHARS).collect());
        }
    }
}

pub struct Outcome<T> {
    pub original: T,
    pub normalized: T,
    pub report: DeobfuscationReport,
}

#[derive(Debug, thiserror::Error)]
pub enum ManagerError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("invalid pipeline: {0}")]
    Spec(#[from] SpecError),
    #[error("no pass named {0:?} is registered")]
    UnknownPass(String),
    #[error("a pass named {0:?} is already registered")]
    DuplicatePass(&'static str),
}

pub struct PassManager<T: PassTarget> {
    passes: Vec<Box<dyn Pass<T>>>,
    validator: Box<dyn Validator<T>>,
}

#[derive(Default)]
struct RunState {
    used: BudgetsUsed,
    partial: BTreeSet<PartialReason>,
}

impl RunState {
    fn exhausted(&mut self, budget: BudgetKind) {
        self.partial
            .insert(PartialReason::BudgetExhausted { budget });
    }
}

/// A pass run's changes grouped so that changes sharing an edit stay together.
struct Plan<'p, E> {
    edits: &'p [E],
    evidence: Vec<ChangeEvidence>,
    units: Vec<Unit>,
    support: Vec<usize>,
}

struct Unit {
    evidence: Vec<usize>,
    edits: Vec<usize>,
}

struct Bisection<T> {
    accepted: Vec<usize>,
    candidate: Option<T>,
    joint: Validation,
    rejected: Vec<(usize, Validation)>,
}

impl<T: PassTarget> PassManager<T> {
    pub fn new(validator: Box<dyn Validator<T>>) -> Self {
        Self {
            passes: Vec::new(),
            validator,
        }
    }

    pub fn register(&mut self, pass: Box<dyn Pass<T>>) -> Result<(), ManagerError> {
        if self.passes.iter().any(|known| known.id() == pass.id()) {
            return Err(ManagerError::DuplicatePass(pass.id()));
        }
        self.passes.push(pass);
        Ok(())
    }

    pub fn pass_ids(&self) -> Vec<&'static str> {
        self.passes.iter().map(|pass| pass.id()).collect()
    }

    /// Runs `spec` from `original` until a round changes nothing or a budget
    /// runs out. `original` is never modified.
    pub fn run(
        &self,
        original: &T,
        spec: &PipelineSpec,
        cancel: Cancellation<'_>,
    ) -> Result<Outcome<T>, ManagerError> {
        spec.validate()?;
        let mut selected = Vec::with_capacity(spec.passes.len());
        for pass_spec in &spec.passes {
            let pass = self
                .passes
                .iter()
                .find(|pass| pass.id() == pass_spec.id)
                .ok_or_else(|| ManagerError::UnknownPass(pass_spec.id.clone()))?;
            selected.push((pass.as_ref(), pass_spec));
        }
        let budgets = spec.budgets;
        let mut state = RunState::default();
        let mut records = Vec::new();
        let mut current = original.clone();
        let mut converged = false;
        let mut stopped = false;
        'rounds: for round in 1..=budgets.max_rounds {
            cancel.check()?;
            state.used.rounds = round;
            let mut changed = false;
            for &(pass, pass_spec) in &selected {
                cancel.check()?;
                if !pass_spec.enabled {
                    if round == 1 {
                        records.push(skipped_record(pass, round, SkipReason::Disabled));
                    }
                    continue;
                }
                if let Err(reason) = pass.preconditions(&current) {
                    records.push(skipped_record(pass, round, reason));
                    continue;
                }
                if state.used.pass_runs >= budgets.max_pass_runs {
                    state.exhausted(BudgetKind::PassRuns);
                    stopped = true;
                    break 'rounds;
                }
                state.used.pass_runs += 1;
                let (record, next) =
                    self.run_pass(pass, pass_spec, &current, round, spec, &mut state, cancel)?;
                records.push(record);
                if let Some(next) = next {
                    current = next;
                    changed = true;
                }
            }
            if !changed {
                converged = true;
                break;
            }
        }
        if !converged && !stopped {
            state.exhausted(BudgetKind::Rounds);
        }
        let status = if state.partial.is_empty() {
            ReportStatus::Complete
        } else {
            ReportStatus::Partial {
                reasons: state.partial.into_iter().collect(),
            }
        };
        Ok(Outcome {
            original: original.clone(),
            normalized: current,
            report: DeobfuscationReport {
                schema_version: REPORT_SCHEMA_VERSION,
                pipeline: spec.clone(),
                policy: spec.policy,
                rounds: state.used.rounds,
                records,
                status,
                budgets_used: state.used,
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_pass(
        &self,
        pass: &dyn Pass<T>,
        pass_spec: &PassSpec,
        current: &T,
        round: u32,
        spec: &PipelineSpec,
        state: &mut RunState,
        cancel: Cancellation<'_>,
    ) -> Result<(PassRecord, Option<T>), Cancelled> {
        let mut ctx = PassContext::new(round, &pass_spec.parameters, &spec.assumptions);
        let PassOutput {
            edits,
            evidence,
            payload,
            skipped,
        } = pass.run(current, &mut ctx, cancel)?;
        cancel.check()?;
        let mut record = PassRecord {
            pass_id: pass.id().into(),
            pass_version: pass.version(),
            round,
            outcome: PassOutcome::NoChange,
            changes: Vec::new(),
            suggestions: Vec::new(),
            rejected: Vec::new(),
            spot_check: None,
            notes: ctx.notes,
            payload,
        };
        if let Some(skipped) = skipped {
            record.outcome = PassOutcome::Skipped {
                reason: skipped.reason,
                message: skipped.message,
            };
            return Ok((record, None));
        }
        let plan = match Plan::new(&edits, evidence) {
            Ok(plan) => plan,
            Err(message) => {
                record.outcome = PassOutcome::InvalidOutput {
                    message: message.into(),
                };
                return Ok((record, None));
            }
        };
        record.changes = plan
            .evidence
            .iter()
            .filter(|change| change.edits.is_empty())
            .cloned()
            .collect();
        let unchanged = |record: &mut PassRecord| {
            record.outcome = if record.changes.is_empty() {
                PassOutcome::NoChange
            } else {
                PassOutcome::Annotated
            };
        };
        if plan.units.is_empty() {
            unchanged(&mut record);
            return Ok((record, None));
        }
        let all: Vec<usize> = (0..plan.units.len()).collect();
        let full = match current.apply(&plan.edits_for(&all)) {
            Ok(full) => full,
            Err(error) => {
                record.outcome = PassOutcome::InvalidOutput {
                    message: error.to_string(),
                };
                return Ok((record, None));
            }
        };
        if full == *current {
            unchanged(&mut record);
            return Ok((record, None));
        }

        let budgets = spec.budgets;
        let first = self.check(current, &full, budgets, state, cancel)?;
        let Bisection {
            accepted,
            candidate,
            joint,
            mut rejected,
        } = match first {
            Some(failure) if failure.is_rejected() => {
                self.bisect(current, &plan, failure, budgets, state, cancel)?
            }
            checked => Bisection {
                accepted: all,
                candidate: Some(full),
                joint: checked.unwrap_or(BUDGET_INCONCLUSIVE),
                rejected: Vec::new(),
            },
        };

        // The policy admits a unit when every change's own claim, combined
        // with the check of the accepted set, is admitted. When some unit is
        // withheld, that check is not admitted, so each admitted unit stands
        // on its own claim and stays admitted under the check of its subset.
        let (admitted, withheld): (Vec<usize>, Vec<usize>) = accepted.iter().partition(|&&unit| {
            plan.changes(unit)
                .all(|change| spec.policy.admits(&combined(&change.validation, &joint)))
        });
        let mut suggested = Vec::new();
        let (applied, next, spot) = if withheld.is_empty() {
            (accepted, candidate, joint.clone())
        } else {
            suggested = withheld;
            if admitted.is_empty() {
                (Vec::new(), None, joint.clone())
            } else {
                match current.apply(&plan.edits_for(&admitted)) {
                    Err(error) => {
                        let failure = inconclusive(InconclusiveReason::InvalidEdits {
                            message: error.to_string(),
                        });
                        rejected.extend(admitted.iter().map(|&unit| (unit, failure.clone())));
                        (Vec::new(), None, failure)
                    }
                    Ok(subset) => match self.check(current, &subset, budgets, state, cancel)? {
                        Some(failure) if failure.is_rejected() => {
                            rejected.extend(admitted.iter().map(|&unit| (unit, failure.clone())));
                            (Vec::new(), None, failure)
                        }
                        checked => (
                            admitted,
                            Some(subset),
                            checked.unwrap_or(BUDGET_INCONCLUSIVE),
                        ),
                    },
                }
            }
        };
        let next = next.filter(|next| next != current);

        if let Some(next) = &next {
            // Code the applied changes leave unreachable is removed on their
            // evidence: proved when they all are, otherwise with the first
            // claim among them that is not a proof.
            let mut removal = None;
            let mut depends_on = BTreeSet::new();
            for &unit in &applied {
                for change in plan.changes(unit) {
                    depends_on.extend(change.depends_on.iter().copied());
                    let change = labeled(change, &spot);
                    if removal.is_none() && !change.validation.is_proved() {
                        removal = Some(change.validation.clone());
                    }
                    record.changes.push(change);
                }
            }
            let removed = current.removed(next);
            if !removed.is_empty() {
                record.changes.push(ChangeEvidence {
                    kind: ChangeKind::UnreachableRemoved,
                    sources: removed,
                    rule: "reachability".into(),
                    validation: removal.unwrap_or(Validation::Proved {
                        method: ProofMethod::Constructive,
                    }),
                    depends_on: depends_on.into_iter().collect(),
                    edits: plan.support.iter().map(|&edit| edit as u32).collect(),
                });
            }
        }
        for &unit in &suggested {
            for change in plan.changes(unit) {
                record.suggestions.push(labeled(change, &joint));
            }
        }
        rejected.sort_by_key(|(unit, _)| *unit);
        for (unit, failure) in &rejected {
            for change in plan.changes(*unit) {
                let mut change = change.clone();
                change.validation = failure.clone();
                record.rejected.push(change);
            }
        }
        record.spot_check = Some(spot);
        record.outcome = if next.is_some() {
            PassOutcome::Applied
        } else if !record.suggestions.is_empty() {
            PassOutcome::Suggested
        } else if let Some(change) = record
            .rejected
            .iter()
            .find(|change| change.validation.is_rejected())
            .or(record.rejected.first())
        {
            PassOutcome::Rejected {
                validation: change.validation.clone(),
            }
        } else if record.changes.is_empty() {
            PassOutcome::NoChange
        } else {
            PassOutcome::Annotated
        };
        Ok((record, next))
    }

    /// Checks one candidate, or returns `None` when the validator-input budget
    /// is already spent.
    fn check(
        &self,
        before: &T,
        after: &T,
        budgets: Budgets,
        state: &mut RunState,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Validation>, Cancelled> {
        if state.used.validator_inputs >= budgets.max_validator_inputs {
            state.exhausted(BudgetKind::ValidatorInputs);
            return Ok(None);
        }
        let validation = self.validator.check(before, after, Scope::Function, cancel);
        cancel.check()?;
        state.used.validator_calls += 1;
        state.used.validator_inputs = state
            .used
            .validator_inputs
            .saturating_add(validation.inputs_run());
        Ok(Some(validation))
    }

    /// Halves failing groups of changes, keeping every half that passes
    /// together with those accepted before it. Uses an explicit queue and at
    /// most `max_bisection_checks` validator calls.
    fn bisect(
        &self,
        current: &T,
        plan: &Plan<'_, T::Edit>,
        failure: Validation,
        budgets: Budgets,
        state: &mut RunState,
        cancel: Cancellation<'_>,
    ) -> Result<Bisection<T>, Cancelled> {
        let mut accepted = Vec::new();
        let mut candidate = None;
        let mut joint = None;
        let mut rejected = Vec::new();
        let mut checks = 0;
        let initial = failure.clone();
        let mut queue = VecDeque::from([((0..plan.units.len()).collect::<Vec<_>>(), failure)]);
        while let Some((chunk, failure)) = queue.pop_front() {
            cancel.check()?;
            if let [unit] = chunk.as_slice() {
                rejected.push((*unit, failure));
                continue;
            }
            let (left, right) = chunk.split_at(chunk.len() / 2);
            for half in [left, right] {
                if checks >= budgets.max_bisection_checks {
                    state.exhausted(BudgetKind::BisectionChecks);
                    let unchecked = inconclusive(InconclusiveReason::Budget {
                        budget: BudgetKind::BisectionChecks,
                    });
                    rejected.extend(half.iter().map(|&unit| (unit, unchecked.clone())));
                    continue;
                }
                let mut trial = accepted.clone();
                trial.extend_from_slice(half);
                trial.sort_unstable();
                let verdict = match current.apply(&plan.edits_for(&trial)) {
                    Err(error) => Err(inconclusive(InconclusiveReason::InvalidEdits {
                        message: error.to_string(),
                    })),
                    Ok(built) => match self.check(current, &built, budgets, state, cancel)? {
                        None => {
                            let unchecked = inconclusive(InconclusiveReason::Budget {
                                budget: BudgetKind::ValidatorInputs,
                            });
                            rejected.extend(half.iter().map(|&unit| (unit, unchecked.clone())));
                            continue;
                        }
                        Some(validation) => {
                            checks += 1;
                            state.used.bisection_checks += 1;
                            if validation.is_rejected() {
                                Err(validation)
                            } else {
                                Ok((built, validation))
                            }
                        }
                    },
                };
                match verdict {
                    Ok((built, validation)) => {
                        accepted = trial;
                        candidate = Some(built);
                        joint = Some(validation);
                    }
                    Err(failure) => match half {
                        [unit] => rejected.push((*unit, failure)),
                        _ => queue.push_back((half.to_vec(), failure)),
                    },
                }
            }
        }
        Ok(Bisection {
            accepted,
            candidate,
            joint: joint.unwrap_or(initial),
            rejected,
        })
    }
}

const BUDGET_INCONCLUSIVE: Validation = Validation::Inconclusive {
    reason: InconclusiveReason::Budget {
        budget: BudgetKind::ValidatorInputs,
    },
};

fn inconclusive(reason: InconclusiveReason) -> Validation {
    Validation::Inconclusive { reason }
}

/// A change's own claim combined with the validator's check of a candidate
/// that contains it (spec section 4.2: the pass's proof, else the
/// validator's result). A rejection or a proof from either side decides.
/// Otherwise a pass's own `Tested` or `Observed` claim is kept, with the check
/// recorded beside it as the spot check, and a change that makes no claim of
/// its own (`Inconclusive`) takes the check. [`Plan::new`] refuses output in
/// which a pass claims `Rejected`; such a claim would also never be admitted.
fn combined(own: &Validation, check: &Validation) -> Validation {
    match (own, check) {
        (_, Validation::Rejected { .. }) => check.clone(),
        (Validation::Rejected { .. } | Validation::Proved { .. }, _) => own.clone(),
        (_, Validation::Proved { .. }) => check.clone(),
        (Validation::Tested { .. } | Validation::Observed { .. }, _) => own.clone(),
        _ => check.clone(),
    }
}

fn labeled(change: &ChangeEvidence, check: &Validation) -> ChangeEvidence {
    let mut change = change.clone();
    change.validation = combined(&change.validation, check);
    change
}

fn skipped_record<T: PassTarget>(pass: &dyn Pass<T>, round: u32, reason: SkipReason) -> PassRecord {
    PassRecord {
        pass_id: pass.id().into(),
        pass_version: pass.version(),
        round,
        outcome: PassOutcome::Skipped {
            message: reason.message(),
            reason,
        },
        changes: Vec::new(),
        suggestions: Vec::new(),
        rejected: Vec::new(),
        spot_check: None,
        notes: Vec::new(),
        payload: PassPayload::None,
    }
}

impl<'p, E: Clone> Plan<'p, E> {
    fn new(edits: &'p [E], evidence: Vec<ChangeEvidence>) -> Result<Self, &'static str> {
        if edits.len() > MAX_PASS_EDITS
            || evidence.len() > MAX_PASS_EVIDENCE
            || evidence
                .iter()
                .map(|change| change.edits.len())
                .sum::<usize>()
                > MAX_PASS_EDIT_REFERENCES
        {
            return Err("The pass returned more edits or changes than a run allows.");
        }
        if evidence
            .iter()
            .flat_map(|change| &change.edits)
            .any(|&edit| edit as usize >= edits.len())
        {
            return Err("A change names an edit the pass did not return.");
        }
        if evidence
            .iter()
            .any(|change| change.validation.is_rejected())
        {
            return Err("A change claims its own rejection; a pass drops such a change.");
        }
        // Union-find over changes: changes that share an edit form one unit.
        let mut parent: Vec<usize> = (0..evidence.len()).collect();
        let mut owner: Vec<Option<usize>> = vec![None; edits.len()];
        for (index, change) in evidence.iter().enumerate() {
            for &edit in &change.edits {
                match owner[edit as usize] {
                    None => owner[edit as usize] = Some(index),
                    Some(other) => {
                        let (a, b) = (root(&mut parent, index), root(&mut parent, other));
                        parent[a.max(b)] = a.min(b);
                    }
                }
            }
        }
        let mut unit_of_root = BTreeMap::new();
        let mut units: Vec<Unit> = Vec::new();
        for (index, change) in evidence.iter().enumerate() {
            if change.edits.is_empty() {
                continue;
            }
            let key = root(&mut parent, index);
            let unit = *unit_of_root.entry(key).or_insert_with(|| {
                units.push(Unit {
                    evidence: Vec::new(),
                    edits: Vec::new(),
                });
                units.len() - 1
            });
            let unit = &mut units[unit];
            unit.evidence.push(index);
            unit.edits
                .extend(change.edits.iter().map(|&edit| edit as usize));
        }
        for unit in &mut units {
            unit.edits.sort_unstable();
            unit.edits.dedup();
        }
        let support: Vec<usize> = (0..edits.len())
            .filter(|&edit| owner[edit].is_none())
            .collect();
        if units.is_empty() && !edits.is_empty() {
            return Err("The pass returned edits that no change names.");
        }
        Ok(Self {
            edits,
            evidence,
            units,
            support,
        })
    }

    /// The edits of `units`, plus the support edits, in pass order.
    fn edits_for(&self, units: &[usize]) -> Vec<E> {
        if units.is_empty() {
            return Vec::new();
        }
        let mut indices: Vec<usize> = units
            .iter()
            .flat_map(|&unit| self.units[unit].edits.iter().copied())
            .chain(self.support.iter().copied())
            .collect();
        indices.sort_unstable();
        indices.dedup();
        indices
            .into_iter()
            .map(|index| self.edits[index].clone())
            .collect()
    }

    fn changes(&self, unit: usize) -> impl Iterator<Item = &ChangeEvidence> {
        self.units[unit]
            .evidence
            .iter()
            .map(|&index| &self.evidence[index])
    }
}

fn root(parent: &mut [usize], mut index: usize) -> usize {
    while parent[index] != index {
        parent[index] = parent[parent[index]];
        index = parent[index];
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::deobf::report::{ApplyPolicy, ClaimLabel, Coverage};

    /// A target of numbered slots, for manager logic without IR.
    #[derive(Debug, Clone, PartialEq)]
    struct Slots(Vec<u8>);

    #[derive(Debug, Clone)]
    struct Set(usize, u8);

    impl PassTarget for Slots {
        type Edit = Set;

        fn apply(&self, edits: &[Set]) -> Result<Self, EditError> {
            let mut next = self.clone();
            for &Set(slot, value) in edits {
                *next
                    .0
                    .get_mut(slot)
                    .ok_or(EditError::MissingInstruction(slot as u64))? = value;
            }
            Ok(next)
        }
    }

    /// Rejects any candidate whose slot 0 differs from the original.
    struct GuardSlotZero;

    impl Validator<Slots> for GuardSlotZero {
        fn check(
            &self,
            before: &Slots,
            after: &Slots,
            _: Scope,
            _: Cancellation<'_>,
        ) -> Validation {
            if before.0[0] == after.0[0] {
                Validation::Tested {
                    inputs: 4,
                    seed: 7,
                    coverage: Coverage::default(),
                }
            } else {
                Validation::Rejected {
                    counterexample: crate::ir::deobf::Input {
                        index: 2,
                        origin: crate::ir::deobf::InputOrigin::Supplied,
                        registers: Vec::new(),
                        xmm: Vec::new(),
                        memory: Vec::new(),
                    },
                    divergence: crate::ir::deobf::Divergence {
                        observable: crate::ir::deobf::Observable::Termination,
                        expected: crate::ir::deobf::ObservedValue::Bits {
                            bits: u64::from(before.0[0]),
                        },
                        actual: crate::ir::deobf::ObservedValue::Bits {
                            bits: u64::from(after.0[0]),
                        },
                        first_va: None,
                    },
                }
            }
        }
    }

    fn constructive() -> Validation {
        Validation::Proved {
            method: ProofMethod::Constructive,
        }
    }

    /// The claim of a pass that has no evidence of its own.
    fn no_claim() -> Validation {
        inconclusive(InconclusiveReason::NoValidator)
    }

    /// Sets each listed slot to 9, one change per slot, each with `claim`.
    struct SetSlots {
        slots: Vec<usize>,
        claim: Validation,
    }

    impl Pass<Slots> for SetSlots {
        fn id(&self) -> &'static str {
            "test.set_slots"
        }

        fn version(&self) -> u32 {
            1
        }

        fn preconditions(&self, _: &Slots) -> Result<(), SkipReason> {
            Ok(())
        }

        fn run(
            &self,
            target: &Slots,
            ctx: &mut PassContext<'_>,
            _: Cancellation<'_>,
        ) -> Result<PassOutput<Slots>, Cancelled> {
            ctx.note("setting slots");
            let slots: Vec<usize> = self
                .slots
                .iter()
                .copied()
                .filter(|&slot| target.0[slot] != 9)
                .collect();
            Ok(PassOutput {
                edits: slots.iter().map(|&slot| Set(slot, 9)).collect(),
                evidence: (0..slots.len())
                    .map(|index| ChangeEvidence {
                        kind: ChangeKind::OperationReplaced,
                        sources: Vec::new(),
                        rule: format!("slot.{}", slots[index]),
                        validation: self.claim.clone(),
                        depends_on: Vec::new(),
                        edits: vec![index as u32],
                    })
                    .collect(),
                payload: PassPayload::None,
                skipped: None,
            })
        }
    }

    fn manager(pass: SetSlots) -> PassManager<Slots> {
        let mut manager = PassManager::new(Box::new(GuardSlotZero));
        manager.register(Box::new(pass)).unwrap();
        manager
    }

    #[test]
    fn bisection_isolates_every_failing_change_within_budget() {
        let manager = manager(SetSlots {
            slots: vec![1, 0, 2, 3],
            claim: constructive(),
        });
        let outcome = manager
            .run(
                &Slots(vec![0; 4]),
                &PipelineSpec::new(&["test.set_slots"]),
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(outcome.normalized, Slots(vec![0, 9, 9, 9]));
        let first = &outcome.report.records[0];
        assert_eq!(first.outcome, PassOutcome::Applied);
        assert_eq!(first.notes, ["setting slots"]);
        let rules = |changes: &[ChangeEvidence]| -> Vec<String> {
            changes.iter().map(|change| change.rule.clone()).collect()
        };
        assert_eq!(rules(&first.changes), ["slot.1", "slot.2", "slot.3"]);
        assert_eq!(rules(&first.rejected), ["slot.0"]);
        assert!(first.rejected[0].validation.is_rejected());
        assert_eq!(
            first.spot_check.as_ref().map(Validation::label),
            Some(ClaimLabel::Tested)
        );
        // Second round changes nothing, so the run converged.
        assert_eq!(outcome.report.rounds, 2);
        assert_eq!(outcome.report.status, ReportStatus::Complete);
        // Halves [1, 0] and [2, 3], then [1] and [0] after [2, 3] passed.
        assert_eq!(outcome.report.budgets_used.bisection_checks, 4);
        assert_eq!(outcome.report.budgets_used.validator_calls, 6);
    }

    #[test]
    fn an_exhausted_bisection_budget_withholds_unchecked_changes() {
        let manager = manager(SetSlots {
            slots: vec![0, 1, 2, 3],
            claim: constructive(),
        });
        let mut spec = PipelineSpec::new(&["test.set_slots"]);
        spec.budgets.max_bisection_checks = 1;
        let outcome = manager
            .run(&Slots(vec![0; 4]), &spec, Cancellation::NEVER)
            .unwrap();
        // One check rejects [0, 1]; the other half is never checked.
        assert_eq!(outcome.normalized, Slots(vec![0; 4]));
        let record = &outcome.report.records[0];
        assert!(matches!(record.outcome, PassOutcome::Rejected { .. }));
        assert_eq!(record.rejected.len(), 4);
        assert_eq!(
            record.rejected[2].validation,
            inconclusive(InconclusiveReason::Budget {
                budget: BudgetKind::BisectionChecks
            })
        );
        assert_eq!(
            outcome.report.status,
            ReportStatus::Partial {
                reasons: vec![PartialReason::BudgetExhausted {
                    budget: BudgetKind::BisectionChecks
                }]
            }
        );
    }

    #[test]
    fn unproved_changes_are_suggestions_unless_the_policy_is_aggressive() {
        let pass = || SetSlots {
            slots: vec![1],
            claim: no_claim(),
        };
        let original = Slots(vec![0; 2]);
        let mut spec = PipelineSpec::new(&["test.set_slots"]);
        let cautious = manager(pass())
            .run(&original, &spec, Cancellation::NEVER)
            .unwrap();
        assert_eq!(cautious.normalized, original);
        let record = &cautious.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Suggested);
        assert_eq!(record.suggestions[0].validation.label(), ClaimLabel::Tested);

        spec.policy = ApplyPolicy::Aggressive;
        let aggressive = manager(pass())
            .run(&original, &spec, Cancellation::NEVER)
            .unwrap();
        assert_eq!(aggressive.normalized, Slots(vec![0, 9]));
        assert_eq!(aggressive.report.policy, ApplyPolicy::Aggressive);
        assert_eq!(
            aggressive.report.records[0].changes[0].validation.summary(),
            "tested on 4 inputs (seed 0x7)"
        );
    }

    /// Proves every candidate, as an SMT validator would.
    struct ProveAll;

    impl Validator<Slots> for ProveAll {
        fn check(&self, _: &Slots, _: &Slots, _: Scope, _: Cancellation<'_>) -> Validation {
            Validation::Proved {
                method: ProofMethod::Exhaustive { width: 8 },
            }
        }
    }

    #[test]
    fn a_pass_keeps_its_own_tested_or_observed_claim() {
        let observed = Validation::Observed {
            runs: 3,
            coverage: Coverage::default(),
        };
        let tested = Validation::Tested {
            inputs: 2,
            seed: 5,
            coverage: Coverage::default(),
        };
        let claimed = |slots: Vec<usize>, claim: &Validation| SetSlots {
            slots,
            claim: claim.clone(),
        };
        let run = |validator: Box<dyn Validator<Slots>>, pass: SetSlots, policy| {
            let mut manager = PassManager::new(validator);
            manager.register(Box::new(pass)).unwrap();
            let mut spec = PipelineSpec::new(&["test.set_slots"]);
            spec.policy = policy;
            manager
                .run(&Slots(vec![0; 3]), &spec, Cancellation::NEVER)
                .unwrap()
        };
        let aggressive = ApplyPolicy::Aggressive;

        // A tested validator does not replace the pass's trace-backed claim;
        // its check is recorded as the spot check.
        let outcome = run(
            Box::new(GuardSlotZero),
            claimed(vec![1], &observed),
            aggressive,
        );
        assert_eq!(outcome.normalized, Slots(vec![0, 9, 0]));
        let record = &outcome.report.records[0];
        assert_eq!(record.changes[0].validation, observed);
        assert_eq!(record.changes[0].validation.summary(), "observed on 3 runs");
        assert_eq!(
            record.spot_check.as_ref().map(Validation::label),
            Some(ClaimLabel::Tested)
        );
        let outcome = run(
            Box::new(GuardSlotZero),
            claimed(vec![1], &tested),
            aggressive,
        );
        assert_eq!(outcome.report.records[0].changes[0].validation, tested);

        // An inconclusive check leaves the claim standing; only a rejection
        // blocks it.
        let outcome = run(
            Box::new(NoValidator),
            claimed(vec![1], &observed),
            aggressive,
        );
        assert_eq!(outcome.normalized, Slots(vec![0, 9, 0]));
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Applied);
        assert_eq!(record.changes[0].validation, observed);
        assert_eq!(record.spot_check, Some(no_claim()));

        // Under the default policy the change is a suggestion with its label.
        let outcome = run(
            Box::new(NoValidator),
            claimed(vec![1], &observed),
            ApplyPolicy::ProvedOnly,
        );
        assert_eq!(outcome.normalized, Slots(vec![0; 3]));
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Suggested);
        assert_eq!(record.suggestions[0].validation, observed);

        // A proof from the validator is stronger than the pass's own claim.
        let outcome = run(
            Box::new(ProveAll),
            claimed(vec![1], &observed),
            ApplyPolicy::ProvedOnly,
        );
        assert_eq!(outcome.normalized, Slots(vec![0, 9, 0]));
        assert_eq!(
            outcome.report.records[0].changes[0].validation,
            Validation::Proved {
                method: ProofMethod::Exhaustive { width: 8 }
            }
        );

        // A rejection from the validator wins over the claim.
        let outcome = run(
            Box::new(GuardSlotZero),
            claimed(vec![0, 2], &observed),
            aggressive,
        );
        assert_eq!(outcome.normalized, Slots(vec![0, 0, 9]));
        let record = &outcome.report.records[0];
        assert_eq!(record.changes.len(), 1);
        assert_eq!(record.changes[0].rule, "slot.2");
        assert_eq!(record.changes[0].validation, observed);
        assert_eq!(record.rejected[0].rule, "slot.0");
        assert!(record.rejected[0].validation.is_rejected());

        // A pass cannot propose a change it claims is rejected.
        let rejection = GuardSlotZero.check(
            &Slots(vec![0]),
            &Slots(vec![1]),
            Scope::Function,
            Cancellation::NEVER,
        );
        assert!(rejection.is_rejected());
        let outcome = run(
            Box::new(GuardSlotZero),
            claimed(vec![1], &rejection),
            aggressive,
        );
        assert_eq!(outcome.normalized, Slots(vec![0; 3]));
        assert!(matches!(
            outcome.report.records[0].outcome,
            PassOutcome::InvalidOutput { .. }
        ));
    }

    /// Sets each listed slot to 9, one change per slot, each with its own
    /// claim.
    struct ClaimedSlots(Vec<(usize, Validation)>);

    impl Pass<Slots> for ClaimedSlots {
        fn id(&self) -> &'static str {
            "test.claimed_slots"
        }

        fn version(&self) -> u32 {
            1
        }

        fn preconditions(&self, _: &Slots) -> Result<(), SkipReason> {
            Ok(())
        }

        fn run(
            &self,
            target: &Slots,
            _: &mut PassContext<'_>,
            _: Cancellation<'_>,
        ) -> Result<PassOutput<Slots>, Cancelled> {
            let claims: Vec<&(usize, Validation)> = self
                .0
                .iter()
                .filter(|(slot, _)| target.0[*slot] != 9)
                .collect();
            Ok(PassOutput {
                edits: claims.iter().map(|(slot, _)| Set(*slot, 9)).collect(),
                evidence: claims
                    .iter()
                    .enumerate()
                    .map(|(index, (slot, claim))| ChangeEvidence {
                        kind: ChangeKind::OperationReplaced,
                        sources: Vec::new(),
                        rule: format!("slot.{slot}"),
                        validation: claim.clone(),
                        depends_on: Vec::new(),
                        edits: vec![index as u32],
                    })
                    .collect(),
                payload: PassPayload::None,
                skipped: None,
            })
        }
    }

    /// Judges each candidate by its slots alone.
    struct ByCandidate(fn(&Slots) -> Validation);

    impl Validator<Slots> for ByCandidate {
        fn check(&self, _: &Slots, after: &Slots, _: Scope, _: Cancellation<'_>) -> Validation {
            (self.0)(after)
        }
    }

    /// `Tested` on one input per slot set to 9, so each check of a different
    /// candidate leaves a different spot check.
    fn tested_by_nines(after: &Slots) -> Validation {
        Validation::Tested {
            inputs: after.0.iter().filter(|&&slot| slot == 9).count() as u32,
            seed: 7,
            coverage: Coverage::default(),
        }
    }

    fn rejection() -> Validation {
        GuardSlotZero.check(
            &Slots(vec![0]),
            &Slots(vec![1]),
            Scope::Function,
            Cancellation::NEVER,
        )
    }

    #[test]
    fn a_withheld_unit_leaves_the_admitted_subset_to_be_applied_and_checked_alone() {
        let observed = Validation::Observed {
            runs: 3,
            coverage: Coverage::default(),
        };
        // Slot 1 carries a proof, slot 2 only an observation.
        let run = |check: fn(&Slots) -> Validation| {
            let mut manager = PassManager::new(Box::new(ByCandidate(check)));
            manager
                .register(Box::new(ClaimedSlots(vec![
                    (1, constructive()),
                    (2, observed.clone()),
                ])))
                .unwrap();
            manager
                .run(
                    &Slots(vec![0; 3]),
                    &PipelineSpec::new(&["test.claimed_slots"]),
                    Cancellation::NEVER,
                )
                .unwrap()
        };

        // The joint candidate passes, but ProvedOnly withholds the observed
        // change: only the proved one is applied, and the spot check is the
        // check of that subset (one slot set), not of the joint candidate.
        let outcome = run(tested_by_nines);
        assert_eq!(outcome.normalized, Slots(vec![0, 9, 0]));
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Applied);
        assert_eq!(record.changes.len(), 1);
        assert_eq!(record.changes[0].rule, "slot.1");
        assert_eq!(record.changes[0].validation, constructive());
        assert_eq!(record.suggestions.len(), 1);
        assert_eq!(record.suggestions[0].rule, "slot.2");
        assert_eq!(record.suggestions[0].validation, observed);
        assert!(record.rejected.is_empty());
        assert_eq!(record.spot_check, Some(tested_by_nines(&Slots(vec![9]))));
        // Round 1 checks the joint candidate and the subset; round 2 checks
        // the observed change alone, withholds it again, and converges.
        assert_eq!(outcome.report.budgets_used.validator_calls, 3);
        assert_eq!(outcome.report.records[1].outcome, PassOutcome::Suggested);

        // When the subset fails its own check, the admitted change is
        // rejected with that failure and nothing is applied, although the
        // joint candidate passed.
        let outcome = run(|after| {
            if after.0[1] == 9 && after.0[2] != 9 {
                rejection()
            } else {
                tested_by_nines(after)
            }
        });
        assert_eq!(outcome.normalized, Slots(vec![0; 3]));
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Suggested);
        assert!(record.changes.is_empty());
        assert_eq!(record.rejected.len(), 1);
        assert_eq!(record.rejected[0].rule, "slot.1");
        assert_eq!(record.rejected[0].validation, rejection());
        assert_eq!(record.suggestions[0].rule, "slot.2");
        assert_eq!(record.suggestions[0].validation, observed);
        assert_eq!(record.spot_check, Some(rejection()));
        assert_eq!(outcome.report.records.len(), 1);
    }

    #[test]
    fn budgets_disabled_passes_and_unknown_ids_are_reported() {
        let manager = manager(SetSlots {
            slots: vec![1],
            claim: constructive(),
        });
        let original = Slots(vec![0; 2]);
        assert!(matches!(
            manager.run(&original, &PipelineSpec::new(&["missing"]), Cancellation::NEVER),
            Err(ManagerError::UnknownPass(id)) if id == "missing"
        ));
        let mut disabled = PipelineSpec::new(&["test.set_slots"]);
        disabled.passes[0].enabled = false;
        let outcome = manager
            .run(&original, &disabled, Cancellation::NEVER)
            .unwrap();
        assert_eq!(outcome.normalized, original);
        assert!(matches!(
            outcome.report.records[0].outcome,
            PassOutcome::Skipped {
                reason: SkipReason::Disabled,
                ..
            }
        ));

        let mut limited = PipelineSpec::new(&["test.set_slots"]);
        limited.budgets.max_pass_runs = 1;
        let outcome = manager
            .run(&original, &limited, Cancellation::NEVER)
            .unwrap();
        assert_eq!(outcome.normalized, Slots(vec![0, 9]));
        assert_eq!(
            outcome.report.status,
            ReportStatus::Partial {
                reasons: vec![PartialReason::BudgetExhausted {
                    budget: BudgetKind::PassRuns
                }]
            }
        );
        let mut duplicate = PassManager::<Slots>::new(Box::new(NoValidator));
        duplicate
            .register(Box::new(SetSlots {
                slots: Vec::new(),
                claim: constructive(),
            }))
            .unwrap();
        assert!(matches!(
            duplicate.register(Box::new(SetSlots {
                slots: Vec::new(),
                claim: constructive()
            })),
            Err(ManagerError::DuplicatePass("test.set_slots"))
        ));
    }

    #[test]
    fn malformed_pass_output_is_recorded_not_applied() {
        struct Dangling;
        impl Pass<Slots> for Dangling {
            fn id(&self) -> &'static str {
                "test.dangling"
            }
            fn version(&self) -> u32 {
                1
            }
            fn preconditions(&self, _: &Slots) -> Result<(), SkipReason> {
                Ok(())
            }
            fn run(
                &self,
                _: &Slots,
                _: &mut PassContext<'_>,
                _: Cancellation<'_>,
            ) -> Result<PassOutput<Slots>, Cancelled> {
                Ok(PassOutput {
                    edits: vec![Set(7, 1)],
                    evidence: vec![ChangeEvidence {
                        kind: ChangeKind::OperationReplaced,
                        sources: Vec::new(),
                        rule: "slot.7".into(),
                        validation: Validation::Proved {
                            method: ProofMethod::Constructive,
                        },
                        depends_on: Vec::new(),
                        edits: vec![0, 1],
                    }],
                    payload: PassPayload::None,
                    skipped: None,
                })
            }
        }
        let mut manager = PassManager::new(Box::new(NoValidator));
        manager.register(Box::new(Dangling)).unwrap();
        let outcome = manager
            .run(
                &Slots(vec![0]),
                &PipelineSpec::new(&["test.dangling"]),
                Cancellation::NEVER,
            )
            .unwrap();
        assert!(matches!(
            outcome.report.records[0].outcome,
            PassOutcome::InvalidOutput { .. }
        ));
        assert_eq!(outcome.normalized, Slots(vec![0]));
    }
}
