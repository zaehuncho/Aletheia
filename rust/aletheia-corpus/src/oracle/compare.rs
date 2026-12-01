//! Comparing a candidate record with the native record of the same variant
//! (corpus WP6; design section 5, outcomes 5 and 6; frozen README sections
//! 1 to 5).
//!
//! Scoring must use [`compare_frozen`] with the accepted freeze record
//! (`test-corpus/frozen/ordinary-v1.json`): it is the only public
//! comparison. A pairwise-only check (each record against the other) would
//! let two records that are stale in the same way compare normally, so
//! there is none.
//!
//! Per `(export, case)` of the native record the result is one
//! [`Outcome`]:
//!
//! - `unavailable{mismatched_harness:format_version}` for every case when
//!   either record is not `aletheia.oracle` at the one version this
//!   comparator reads ([`ORACLE_VERSION`]; checked first, also for a record
//!   built in memory or parsed without [`OracleRecord::from_slice`]);
//! - `unavailable{mismatched_inputs:<field>}`,
//!   `unavailable{mismatched_harness:<field>}`, or
//!   `unavailable{mismatched_runtime:vcruntime140}` for every case, before
//!   any case is compared, when the two records were not made from the same
//!   frozen inputs, by the same harness, with the same `VCRUNTIME140.dll`
//!   (also when neither records one), or either record's inputs differ from
//!   the accepted freeze record ([`input_mismatch`]);
//! - `unavailable{reason}` when the native case has no oracle evidence, a
//!   record fails its checks (`invalid_record`), the two runs did not get
//!   the same arena base (`arena`), resolved the C runtime to different
//!   files (`runtime`), have different module baselines (`baseline`), or
//!   did not run the same case sequence and the case may see state the
//!   other side does not (`partial_state:restart|module|heap`, see
//!   [`compare_frozen`]);
//! - `timeout` when the candidate child was killed at its wall-clock limit
//!   in that case;
//! - `diverge{field}` for the first differing field in the order fault,
//!   events, return, memory, module data, FP state; a candidate child that
//!   died in the case is `diverge{fault}`;
//! - `not_run` when the candidate record does not hold the case (filtered);
//! - `validated` otherwise.
//!
//! An `unmatched` pointer class never equals anything. [`CompareMode::
//! SameModule`] (the scoring mode) compares every class exactly.
//! [`CompareMode::CrossVariant`] is only for the `/Od`-against-`/O2`
//! positive control: module pointers compare by declared object and offset
//! (or, for a returned pointer, by the bytes it names), baselines and
//! module-data changes by object name over corpus objects, and undeclared
//! ranges by count.
//!
//! Stored image addresses (WP8 round 5, review M1): an arena word is
//! written in preferred-base form only when it points into the fixture
//! image (in candidate mode: the module copy), and the child lists it in
//! `module_words` and tags its offset in both memory digests. No module
//! ever sits at its preferred base (the runner refuses a child whose module
//! does), so a raw preferred-base value a candidate stores is never a
//! module word. The two records must name the same module words in every
//! mode ([`compare_frozen`] reports a difference as `diverge{memory}`,
//! "image address at arena offset ..."), so a stored image pointer matches
//! only by its class (module and RVA), never as a raw value.
//!
//! Known limit for the scorer (WP8): a candidate that stores an address of
//! its own image into the arena (a function pointer, say) compares raw
//! against the native module address and diverges, although README section
//! 2 classifies corpus code pointers as `code:identity`. No v1 case stores
//! one (zlib is built `Z_SOLO`); a candidate that does needs the child to
//! map its export entries to the fixture's before WP8 relies on it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::record::{
    Baseline, ByteRun, CaseRecord, CaseResult, CaseStatus, DataState, Event, EventValue,
    MemoryDiff, ORACLE_FORMAT, ORACLE_VERSION, OracleRecord, PointerClass, ReturnValue,
};
use crate::build::sha256_hex;
use crate::freeze::{ACCEPTED, FreezeRecord};
use crate::truth::DataOrigin;

/// How module addresses compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareMode {
    /// Native and candidate of the same frozen DLL: every class exactly.
    SameModule,
    /// Two different variants of one program (positive control only).
    CrossVariant,
}

/// The compared field of a divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Fault,
    Events,
    Return,
    Memory,
    ModuleData,
    Fp,
}

/// The comparison outcome of one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Validated,
    Diverge { field: Field, detail: String },
    Unavailable { reason: String },
    Timeout,
    NotRun,
}

/// One compared case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseOutcome {
    pub export: String,
    pub case: String,
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// A frozen input both records of a pair must agree on (and, given the
/// freeze record, each must equal there).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputField {
    /// The freeze record given to [`compare_frozen`] is not accepted.
    FreezeStatus,
    /// A record's variant is not in the freeze record given.
    FreezeVariant,
    /// `sources.freeze_sha256`: the freeze record's own SHA-256.
    FreezeSha256,
    /// `sources.manifest_sha256`.
    ManifestSha256,
    /// `sources.toolchain_id`.
    ToolchainId,
    /// `sources.inputs_sha256`: the variant's plan (`inputs.json`).
    InputsSha256,
    /// `sources.selection_sha256`: the variant's `selection.json`.
    SelectionSha256,
    /// `sources.dll_sha256`: the variant's frozen DLL.
    DllSha256,
    /// `sources.truth_sha256`.
    TruthSha256,
}

impl InputField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreezeStatus => "freeze_status",
            Self::FreezeVariant => "freeze_variant",
            Self::FreezeSha256 => "freeze_sha256",
            Self::ManifestSha256 => "manifest_sha256",
            Self::ToolchainId => "toolchain_id",
            Self::InputsSha256 => "inputs_sha256",
            Self::SelectionSha256 => "selection_sha256",
            Self::DllSha256 => "dll_sha256",
            Self::TruthSha256 => "truth_sha256",
        }
    }
}

/// A harness field both records of a pair must agree on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HarnessField {
    /// `format` and `version`: each record must be [`ORACLE_FORMAT`] at
    /// [`ORACLE_VERSION`] (WP6 review S3), whether or not it was read
    /// through [`OracleRecord::from_slice`].
    FormatVersion,
    RunnerVersion,
    Protocol,
    ChildSha256,
}

impl HarnessField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FormatVersion => "format_version",
            Self::RunnerVersion => "runner_version",
            Self::Protocol => "protocol",
            Self::ChildSha256 => "child_sha256",
        }
    }
}

/// Why no case of a pair can be compared: the records were not made from
/// the same frozen inputs, by the same harness, or with the same
/// `VCRUNTIME140.dll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMismatch {
    /// `mismatched_inputs:<field>`.
    Inputs(InputField),
    /// `mismatched_harness:<field>`.
    Harness(HarnessField),
    /// `mismatched_runtime:vcruntime140`: the two `vcruntime` digests
    /// differ, or a record does not hold one (Codex decision D1).
    Vcruntime,
}

impl InputMismatch {
    /// The `unavailable` reason every case of the pair gets.
    pub fn reason(self) -> String {
        match self {
            Self::Inputs(field) => format!("mismatched_inputs:{}", field.as_str()),
            Self::Harness(field) => format!("mismatched_harness:{}", field.as_str()),
            Self::Vcruntime => "mismatched_runtime:vcruntime140".to_owned(),
        }
    }
}

/// Whether `native` and `candidate` were made from the same frozen inputs,
/// harness, and `VCRUNTIME140.dll`; the first mismatch, if not.
///
/// In order: both records must be [`ORACLE_FORMAT`] at [`ORACLE_VERSION`]
/// ([`HarnessField::FormatVersion`]); the two records' `sources` must
/// agree on the freeze record's SHA-256, the manifest, the toolchain id,
/// the plan, and the selection,
/// and (in [`CompareMode::SameModule`]) the DLL and the truth. Given
/// `freeze`, it must be accepted and hold both variants, and each record's
/// sources must equal its variant's values there (the freeze SHA-256 is
/// that of [`FreezeRecord::to_bytes`], the bytes of the checked-in file).
/// Then the runner version, child protocol, and child script must agree,
/// and both records must hold the `vcruntime` resolution with the same
/// digest (its location may differ: Codex decision D1 requires no single
/// install path); two records that both lack it are a mismatch too.
pub fn input_mismatch(
    native: &OracleRecord,
    candidate: &OracleRecord,
    mode: CompareMode,
    freeze: Option<&FreezeRecord>,
) -> Option<InputMismatch> {
    use InputField as F;
    if let Some(mismatch) = format_mismatch(native, candidate) {
        return Some(mismatch);
    }
    let fields = |record: &OracleRecord| {
        let sources = &record.sources;
        [
            (F::FreezeSha256, Some(sources.freeze_sha256.clone())),
            (F::ManifestSha256, Some(sources.manifest_sha256.clone())),
            (F::ToolchainId, Some(sources.toolchain_id.clone())),
            (F::InputsSha256, Some(sources.inputs_sha256.clone())),
            (F::SelectionSha256, sources.selection_sha256.clone()),
            (F::DllSha256, Some(sources.dll_sha256.clone())),
            (F::TruthSha256, Some(sources.truth_sha256.clone())),
        ]
    };
    // The DLL and the truth are per variant: a cross-variant pair checks
    // them against the freeze record only.
    let per_variant = |field: F| matches!(field, F::DllSha256 | F::TruthSha256);
    for ((field, left), (_, right)) in fields(native).into_iter().zip(fields(candidate)) {
        if left != right && !(mode == CompareMode::CrossVariant && per_variant(field)) {
            return Some(InputMismatch::Inputs(field));
        }
    }
    if let Some(freeze) = freeze {
        if freeze.status != ACCEPTED {
            return Some(InputMismatch::Inputs(F::FreezeStatus));
        }
        let freeze_sha256 = sha256_hex(&freeze.to_bytes());
        for record in [native, candidate] {
            let Some(frozen) = freeze
                .variants
                .iter()
                .find(|frozen| frozen.variant.to_string() == record.variant)
            else {
                return Some(InputMismatch::Inputs(F::FreezeVariant));
            };
            let expected = [
                Some(freeze_sha256.clone()),
                Some(freeze.manifest_sha256.clone()),
                Some(freeze.toolchain_id.clone()),
                Some(frozen.inputs_sha256.clone()),
                frozen.selection_sha256.clone(),
                Some(frozen.dll_sha256.clone()),
                Some(frozen.truth.sha256.clone()),
            ];
            for ((field, found), expected) in fields(record).into_iter().zip(expected) {
                if found != expected {
                    return Some(InputMismatch::Inputs(field));
                }
            }
        }
    }
    let (left, right) = (&native.harness, &candidate.harness);
    for (field, equal) in [
        (
            HarnessField::RunnerVersion,
            left.runner_version == right.runner_version,
        ),
        (HarnessField::Protocol, left.protocol == right.protocol),
        (
            HarnessField::ChildSha256,
            left.child_sha256 == right.child_sha256,
        ),
    ] {
        if !equal {
            return Some(InputMismatch::Harness(field));
        }
    }
    match (&native.vcruntime, &candidate.vcruntime) {
        (Some(left), Some(right)) if left.sha256 == right.sha256 => None,
        _ => Some(InputMismatch::Vcruntime),
    }
}

/// `mismatched_harness:format_version` when either record is not
/// [`ORACLE_FORMAT`] at [`ORACLE_VERSION`], else `None`.
fn format_mismatch(native: &OracleRecord, candidate: &OracleRecord) -> Option<InputMismatch> {
    let stale =
        |record: &OracleRecord| record.format != ORACLE_FORMAT || record.version != ORACLE_VERSION;
    (stale(native) || stale(candidate))
        .then_some(InputMismatch::Harness(HarnessField::FormatVersion))
}

/// Compares every case of `native` with `candidate`, both checked against
/// the accepted freeze record `freeze`. This is the only public
/// comparison, and the scorer compares with it: a check of the two records
/// against each other alone would let two records stale in the same way
/// compare normally.
///
/// First, a record that is not [`ORACLE_FORMAT`] at [`ORACLE_VERSION`]
/// makes every case `unavailable{mismatched_harness:format_version}`. Then
/// both records are checked with [`OracleRecord::check`]; a record that
/// fails makes every case `unavailable{invalid_record}` (native) or
/// `unavailable{candidate:invalid_record}`.
///
/// Then the two must come from the same frozen inputs, harness, and
/// `VCRUNTIME140.dll`, and the freeze record must be accepted and hold
/// each record's inputs ([`input_mismatch`]); otherwise every native case,
/// also one the candidate does not hold, is `unavailable{<mismatch>}`:
/// never compared, never dropped.
///
/// Cases run in plan order in one child per side, so module and heap state
/// evolve through the same sequence only when both sides ran the same cases
/// (frozen README section 3(b)). When they did not (a candidate without
/// some identities, a case filter, a restart on one side only), the state
/// drift is tracked and a case it may reach is
/// `unavailable{partial_state:<why>}`, never compared:
///
/// - `restart`: one side started a fresh child after a case and the other
///   did not; every later case, until both restart at the same case;
/// - `module`: a case that ran on one side only changed a declared object
///   or an undeclared writable byte; every later case (reads of module data
///   are not observable, so any later case may depend on it);
/// - `heap`: a case that ran on one side only used the heap (allocator
///   numbering and contents shift); every later case that uses the heap on
///   either side.
///
/// To compare a partial candidate, run the native DLL over the same
/// selection ([`super::runner::run_native_selected`]) and compare with that
/// record.
///
/// There is no pairwise-only entry (WP6 review S2):
///
/// ```compile_fail
/// use aletheia_corpus::oracle::compare::compare;
/// ```
pub fn compare_frozen(
    native: &OracleRecord,
    candidate: &OracleRecord,
    mode: CompareMode,
    freeze: &FreezeRecord,
) -> Vec<CaseOutcome> {
    compare_with(native, candidate, mode, freeze)
}

fn compare_with(
    native: &OracleRecord,
    candidate: &OracleRecord,
    mode: CompareMode,
    freeze: &FreezeRecord,
) -> Vec<CaseOutcome> {
    let invalid = match (native.check(), candidate.check()) {
        (Err(_), _) => Some("invalid_record"),
        (_, Err(_)) => Some("candidate:invalid_record"),
        _ => None,
    };
    // A stale format or version is reported before the value checks, which
    // are this version's rules.
    let mismatch = match invalid {
        None => input_mismatch(native, candidate, mode, Some(freeze)),
        Some(_) => format_mismatch(native, candidate),
    };
    if let Some(mismatch) = mismatch {
        let reason = mismatch.reason();
        return native
            .cases
            .iter()
            .map(|case| CaseOutcome {
                export: case.export.clone(),
                case: case.case.clone(),
                outcome: Outcome::Unavailable {
                    reason: reason.clone(),
                },
            })
            .collect();
    }
    let program_issue = invalid
        .map(str::to_owned)
        .or_else(|| program_issue(native, candidate, mode));
    let by_key: BTreeMap<(&str, &str), &CaseRecord> = candidate
        .cases
        .iter()
        .map(|case| ((case.export.as_str(), case.case.as_str()), case))
        .collect();
    let heap = HeapRange {
        start: native.arena.heap_offset,
        end: native
            .arena
            .heap_offset
            .saturating_add(native.arena.heap_bytes),
    };
    let pending = candidate_only_drift(native, candidate, heap);
    let native_restarts: BTreeSet<&str> = native.restarts.iter().map(String::as_str).collect();
    let candidate_restarts: BTreeSet<&str> =
        candidate.restarts.iter().map(String::as_str).collect();
    let mut drift = Drift::default();
    native
        .cases
        .iter()
        .map(|case| {
            let key = format!("{}/{}", case.export, case.case);
            let native_fresh = native_restarts.contains(key.as_str());
            let outcome = match by_key.get(&(case.export.as_str(), case.case.as_str())) {
                None => {
                    // Ran natively only.
                    drift.add(case.result.as_ref(), heap);
                    drift.restart |= native_fresh;
                    Outcome::NotRun
                }
                Some(other) => {
                    if let Some(before) = pending.get(key.as_str()) {
                        drift.merge(*before);
                    }
                    let outcome = match (&program_issue, case.status) {
                        (_, CaseStatus::Unavailable) => Outcome::Unavailable {
                            reason: case.reason.clone().unwrap_or_default(),
                        },
                        (Some(reason), _) => Outcome::Unavailable {
                            reason: reason.clone(),
                        },
                        (None, CaseStatus::Recorded) => match drift.reaches(case, other, heap) {
                            Some(why) => Outcome::Unavailable {
                                reason: format!("partial_state:{why}"),
                            },
                            None => compare_case(case, other, mode),
                        },
                    };
                    let candidate_fresh = candidate_restarts.contains(key.as_str())
                        || other.reason.as_deref() == Some(SKIPPED_NATIVE_RESTART);
                    if native_fresh && candidate_fresh {
                        // Both continue in a fresh child: equal state again.
                        drift = Drift::default();
                    } else if native_fresh != candidate_fresh {
                        drift.restart = true;
                    }
                    outcome
                }
            };
            CaseOutcome {
                export: case.export.clone(),
                case: case.case.clone(),
                outcome,
            }
        })
        .collect()
}

/// The reason a candidate gives a case it skipped because the native run
/// lost it and restarted there (see [`super::runner::Candidate::split_after`]).
pub const SKIPPED_NATIVE_RESTART: &str = "skipped_native_restart";

/// The heap region of the arena, as offsets.
#[derive(Debug, Clone, Copy)]
struct HeapRange {
    start: u64,
    end: u64,
}

impl HeapRange {
    fn contains(self, offset: u64) -> bool {
        (self.start..self.end).contains(&offset)
    }
}

/// State that may differ between the two sides.
#[derive(Debug, Clone, Copy, Default)]
struct Drift {
    restart: bool,
    module: bool,
    heap: bool,
}

impl Drift {
    /// Adds the effect of a case that ran on one side only.
    fn add(&mut self, result: Option<&CaseResult>, heap: HeapRange) {
        if let Some(result) = result {
            self.module |=
                !result.module_data.changed.is_empty() || !result.module_data.undeclared.is_empty();
            self.heap |= uses_heap(result, heap);
        }
    }

    fn merge(&mut self, other: Drift) {
        self.restart |= other.restart;
        self.module |= other.module;
        self.heap |= other.heap;
    }

    /// Why the drift may reach this compared case, if it may.
    fn reaches(
        &self,
        native: &CaseRecord,
        candidate: &CaseRecord,
        heap: HeapRange,
    ) -> Option<&'static str> {
        if self.restart {
            return Some("restart");
        }
        if self.module {
            return Some("module");
        }
        let used = |case: &CaseRecord| {
            case.result
                .as_ref()
                .is_some_and(|result| uses_heap(result, heap))
        };
        if self.heap && (used(native) || used(candidate)) {
            return Some("heap");
        }
        None
    }
}

/// For each case both records hold, the drift that candidate-only cases
/// since the previous shared case add (records list cases in plan order).
fn candidate_only_drift(
    native: &OracleRecord,
    candidate: &OracleRecord,
    heap: HeapRange,
) -> BTreeMap<String, Drift> {
    let native_keys: BTreeSet<(&str, &str)> = native
        .cases
        .iter()
        .map(|case| (case.export.as_str(), case.case.as_str()))
        .collect();
    let restarts: BTreeSet<&str> = candidate.restarts.iter().map(String::as_str).collect();
    let mut pending = Drift::default();
    let mut out = BTreeMap::new();
    for case in &candidate.cases {
        let key = format!("{}/{}", case.export, case.case);
        if native_keys.contains(&(case.export.as_str(), case.case.as_str())) {
            out.insert(key, std::mem::take(&mut pending));
        } else {
            pending.add(case.result.as_ref(), heap);
            pending.restart |= restarts.contains(key.as_str());
        }
    }
    out
}

/// Whether a case used the heap: an allocator event, a heap pointer
/// anywhere, an arena change inside the heap region, or a list too long to
/// tell.
fn uses_heap(result: &CaseResult, heap: HeapRange) -> bool {
    let in_heap = |class: &PointerClass| match class {
        PointerClass::Heap { .. } => true,
        PointerClass::Arena { offset } => heap.contains(*offset),
        _ => false,
    };
    let value_in_heap = |value: &EventValue| {
        value.ptr.as_ref().is_some_and(in_heap) || value.after_ptr.as_ref().is_some_and(in_heap)
    };
    let events = &result.events;
    if events.truncated
        || events.listed.iter().any(|event| {
            (event.kind == super::record::EventKind::Import
                && matches!(
                    event.name.as_str(),
                    "malloc" | "calloc" | "realloc" | "free"
                ))
                || event.args.iter().chain(&event.result).any(value_in_heap)
        })
    {
        return true;
    }
    if let ReturnValue::Pointer { value, .. } = &result.ret
        && in_heap(value)
    {
        return true;
    }
    if result
        .fault
        .as_ref()
        .and_then(|fault| fault.address.as_ref())
        .is_some_and(in_heap)
    {
        return true;
    }
    let memory = &result.memory;
    if memory.changed && (memory.truncated || memory.runs.is_empty()) {
        return true;
    }
    if memory.runs.iter().any(|run| {
        let len = (run.hex.len() / 2) as u64;
        run.offset < heap.end && run.offset.saturating_add(len) > heap.start
    }) {
        return true;
    }
    result
        .module_data
        .changed
        .iter()
        .chain(&result.module_data.undeclared)
        .flat_map(|state| &state.pointers)
        .any(|field| in_heap(&field.value))
}

/// A reason every case of the pair is unavailable, if there is one.
fn program_issue(
    native: &OracleRecord,
    candidate: &OracleRecord,
    mode: CompareMode,
) -> Option<String> {
    if let Some(reason) = &native.unavailable {
        return Some(reason.clone());
    }
    if let Some(reason) = &candidate.unavailable {
        if reason == "arena" {
            return Some("arena".to_owned());
        }
        if reason.starts_with("refused:") {
            return Some(format!("candidate_{reason}"));
        }
        return Some(format!("candidate:{reason}"));
    }
    let same_program = native.variant.split('@').next() == candidate.variant.split('@').next();
    if !same_program || (mode == CompareMode::SameModule && native.variant != candidate.variant) {
        return Some("variant".to_owned());
    }
    if native.arena.base_index.is_none() || native.arena.base_index != candidate.arena.base_index {
        return Some("arena".to_owned());
    }
    if native.arena.bases != candidate.arena.bases {
        return Some("arena".to_owned());
    }
    let runtime = |record: &OracleRecord| -> BTreeMap<String, String> {
        record
            .runtime
            .iter()
            .map(|module| (module.module.clone(), module.sha256.clone()))
            .collect()
    };
    let (left, right) = (runtime(native), runtime(candidate));
    if left
        .iter()
        .any(|(name, sha)| right.get(name).is_some_and(|other| other != sha))
    {
        return Some("runtime".to_owned());
    }
    if native.harness.probe_sha256 != candidate.harness.probe_sha256 {
        return Some("probe".to_owned());
    }
    if native.baseline_matches_image != Some(true) {
        return Some("baseline".to_owned());
    }
    match (&native.baseline, &candidate.baseline) {
        (Some(left), Some(right)) => {
            let equal = match mode {
                CompareMode::SameModule => {
                    left.sha256 == right.sha256 && candidate.baseline_matches_image == Some(true)
                }
                CompareMode::CrossVariant => baselines_cross_equal(left, right),
            };
            if !equal {
                return Some("baseline".to_owned());
            }
        }
        _ => return Some("baseline".to_owned()),
    }
    None
}

fn compare_case(left: &CaseRecord, right: &CaseRecord, mode: CompareMode) -> Outcome {
    let Some(expected) = &left.result else {
        return Outcome::Unavailable {
            reason: "no_result".to_owned(),
        };
    };
    let Some(found) = &right.result else {
        return match right.reason.as_deref() {
            Some("timeout") => Outcome::Timeout,
            Some("child_exit") => Outcome::Diverge {
                field: Field::Fault,
                detail: "the candidate child exited during the case".to_owned(),
            },
            Some(reason) => Outcome::Unavailable {
                reason: format!("candidate:{reason}"),
            },
            None => Outcome::Unavailable {
                reason: "candidate:no_result".to_owned(),
            },
        };
    };
    for limit in &found.limits {
        if matches!(
            limit.as_str(),
            "stack_extent" | "harness_error" | "events" | "data_extent"
        ) && !expected.limits.contains(limit)
        {
            return Outcome::Unavailable {
                reason: limit.clone(),
            };
        }
    }
    compare_results(expected, found, mode)
}

fn diverge(field: Field, detail: impl Into<String>) -> Outcome {
    Outcome::Diverge {
        field,
        detail: detail.into(),
    }
}

fn compare_results(expected: &CaseResult, found: &CaseResult, mode: CompareMode) -> Outcome {
    // Fault.
    match (&expected.fault, &found.fault) {
        (None, None) => {}
        (Some(left), Some(right))
            if left.code == right.code
                && left.access == right.access
                && left.during == right.during
                && option_class_eq(left.address.as_ref(), right.address.as_ref(), mode) => {}
        (_, Some(fault)) => {
            return diverge(
                Field::Fault,
                format!(
                    "candidate fault {:#010x} during {}",
                    fault.code, fault.during
                ),
            );
        }
        (Some(fault), None) => {
            return diverge(
                Field::Fault,
                format!("native fault {:#010x} missing", fault.code),
            );
        }
    }
    // Events.
    if let Some(index) = first_event_difference(expected, found, mode) {
        return diverge(Field::Events, format!("event {index}"));
    }
    // Return.
    if found.limits.iter().any(|limit| limit == "hidden_return")
        && !expected.limits.iter().any(|limit| limit == "hidden_return")
    {
        return diverge(
            Field::Return,
            "the hidden return pointer was not returned in RAX",
        );
    }
    if !return_eq(&expected.ret, &found.ret, mode) {
        return diverge(Field::Return, "return value");
    }
    // Memory. The module words first, in every mode (review M1): the same
    // arena words must hold image addresses on both sides, whatever the
    // digests say.
    if expected.memory.module_words != found.memory.module_words {
        return diverge(
            Field::Memory,
            format!(
                "image address at arena offset {:#x}",
                first_word_difference(&expected.memory.module_words, &found.memory.module_words)
            ),
        );
    }
    if (expected.memory.changed != found.memory.changed
        || expected.memory.digest != found.memory.digest)
        && !(mode == CompareMode::CrossVariant
            && equal_outside_module_words(&expected.memory, &found.memory))
    {
        let offset = first_run_difference(&expected.memory.runs, &found.memory.runs);
        return diverge(
            Field::Memory,
            match offset {
                Some(offset) => format!("arena offset {offset:#x}"),
                None => "arena digest".to_owned(),
            },
        );
    }
    // Module data.
    if let Some(detail) = module_difference(expected, found, mode) {
        return diverge(Field::ModuleData, detail);
    }
    // FP state.
    if expected.fp != found.fp {
        return diverge(Field::Fp, "MXCSR or x87 control word");
    }
    Outcome::Validated
}

/// The first arena offset one module-word list holds and the other does
/// not (lists are in arena order; a difference in length or order alone
/// reports the first offset of the longer list).
fn first_word_difference(left: &[u64], right: &[u64]) -> u64 {
    let (a, b): (BTreeSet<u64>, BTreeSet<u64>) = (
        left.iter().copied().collect(),
        right.iter().copied().collect(),
    );
    a.symmetric_difference(&b)
        .next()
        .copied()
        .or_else(|| {
            if left.len() >= right.len() {
                left.first().copied()
            } else {
                right.first().copied()
            }
        })
        .unwrap_or(0)
}

/// Cross-variant control only: the two diffs are complete, name the same
/// module-address words, and agree on every other changed byte. (A module
/// address names a different RVA in a different build, so it cannot be
/// compared across variants.)
fn equal_outside_module_words(left: &MemoryDiff, right: &MemoryDiff) -> bool {
    if left.module_words.is_empty() || left.module_words != right.module_words {
        return false;
    }
    if let (Some(left), Some(right)) = (&left.masked_digest, &right.masked_digest) {
        return left == right;
    }
    if left.truncated || right.truncated {
        return false;
    }
    let words = &left.module_words;
    let outside = |at: u64| !words.iter().any(|word| at >= *word && at - *word < 8);
    let (Some(a), Some(b)) = (run_bytes(&left.runs), run_bytes(&right.runs)) else {
        return false;
    };
    let keep = |map: BTreeMap<u64, u8>| -> BTreeMap<u64, u8> {
        map.into_iter().filter(|(at, _)| outside(*at)).collect()
    };
    keep(a) == keep(b)
}

/// The listed bytes of a run list by arena offset; `None` when the list is
/// over [`super::record::MAX_RUN_BYTES`] in all, is not hex, or an offset
/// overflows (a record [`OracleRecord::check`] refuses).
fn run_bytes(runs: &[ByteRun]) -> Option<BTreeMap<u64, u8>> {
    let mut map = BTreeMap::new();
    let mut total = 0usize;
    for run in runs {
        total = total.checked_add(run.hex.len() / 2)?;
        if total > super::record::MAX_RUN_BYTES || !run.hex.len().is_multiple_of(2) {
            return None;
        }
        for (index, pair) in run.hex.as_bytes().chunks(2).enumerate() {
            let at = run.offset.checked_add(u64::try_from(index).ok()?)?;
            let text = std::str::from_utf8(pair).ok()?;
            map.insert(at, u8::from_str_radix(text, 16).ok()?);
        }
    }
    Some(map)
}

/// The first byte offset at which two run lists disagree (`None` when they
/// agree, or when either list is malformed).
fn first_run_difference(left: &[ByteRun], right: &[ByteRun]) -> Option<u64> {
    let (left, right) = (run_bytes(left)?, run_bytes(right)?);
    let keys: BTreeSet<u64> = left.keys().chain(right.keys()).copied().collect();
    keys.into_iter().find(|key| left.get(key) != right.get(key))
}

fn first_event_difference(
    expected: &CaseResult,
    found: &CaseResult,
    mode: CompareMode,
) -> Option<u64> {
    let (left, right) = (&expected.events, &found.events);
    let exact = left.count == right.count && left.digest == right.digest;
    if exact && mode == CompareMode::SameModule {
        return None;
    }
    let listed = left.listed.len().min(right.listed.len());
    for index in 0..listed {
        if !event_eq(&left.listed[index], &right.listed[index], mode) {
            return Some(index as u64);
        }
    }
    if left.count != right.count {
        return Some(listed as u64);
    }
    if exact {
        return None;
    }
    // Same count, every listed event equal under the mode: equal when both
    // lists are complete.
    if !left.truncated && !right.truncated && left.listed.len() == right.listed.len() {
        return None;
    }
    Some(listed as u64)
}

fn event_eq(left: &Event, right: &Event, mode: CompareMode) -> bool {
    left.kind == right.kind
        && left.name == right.name
        && left.args.len() == right.args.len()
        && left
            .args
            .iter()
            .zip(&right.args)
            .all(|(a, b)| value_eq(a, b, mode))
        && match (&left.result, &right.result) {
            (None, None) => true,
            (Some(a), Some(b)) => value_eq(a, b, mode),
            _ => false,
        }
}

fn value_eq(left: &EventValue, right: &EventValue, mode: CompareMode) -> bool {
    left.int == right.int
        && option_class_eq(left.ptr.as_ref(), right.ptr.as_ref(), mode)
        && left.data == right.data
        && left.after == right.after
        && option_class_eq(left.after_ptr.as_ref(), right.after_ptr.as_ref(), mode)
        && left.state == right.state
}

fn option_class_eq(
    left: Option<&PointerClass>,
    right: Option<&PointerClass>,
    mode: CompareMode,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => class_eq(a, b, mode),
        _ => false,
    }
}

/// Pointer-class equality: `unmatched` never equals anything.
pub fn class_eq(left: &PointerClass, right: &PointerClass, mode: CompareMode) -> bool {
    match (left, right) {
        (PointerClass::Unmatched {}, _) | (_, PointerClass::Unmatched {}) => false,
        (
            PointerClass::Module {
                rva: left_rva,
                object: left_object,
                object_offset: left_offset,
            },
            PointerClass::Module {
                rva: right_rva,
                object: right_object,
                object_offset: right_offset,
            },
        ) => match mode {
            CompareMode::SameModule => {
                left_rva == right_rva && left_object == right_object && left_offset == right_offset
            }
            CompareMode::CrossVariant => {
                left_object.is_some() && left_object == right_object && left_offset == right_offset
            }
        },
        _ => left == right,
    }
}

fn return_eq(left: &ReturnValue, right: &ReturnValue, mode: CompareMode) -> bool {
    match (left, right) {
        (
            ReturnValue::Pointer {
                value: left_value,
                cstr: left_cstr,
            },
            ReturnValue::Pointer {
                value: right_value,
                cstr: right_cstr,
            },
        ) => {
            if mode == CompareMode::CrossVariant
                && matches!(left_value, PointerClass::Module { .. })
                && matches!(right_value, PointerClass::Module { .. })
                && left_cstr.is_some()
            {
                return left_cstr == right_cstr;
            }
            class_eq(left_value, right_value, mode) && left_cstr == right_cstr
        }
        _ => left == right,
    }
}

fn state_eq(left: &DataState, right: &DataState, mode: CompareMode) -> bool {
    let place = match mode {
        CompareMode::SameModule => left.rva == right.rva,
        CompareMode::CrossVariant => true,
    };
    place
        && left.name == right.name
        && left.hex == right.hex
        && left.pointers.len() == right.pointers.len()
        && left
            .pointers
            .iter()
            .zip(&right.pointers)
            .all(|(a, b)| a.at == b.at && class_eq(&a.value, &b.value, mode))
}

fn corpus_objects(states: &[DataState]) -> BTreeMap<&str, &DataState> {
    states
        .iter()
        .filter(|state| state.origin == Some(DataOrigin::Corpus))
        .filter_map(|state| state.name.as_deref().map(|name| (name, state)))
        .collect()
}

fn baselines_cross_equal(left: &Baseline, right: &Baseline) -> bool {
    let (a, b) = (
        corpus_objects(&left.objects),
        corpus_objects(&right.objects),
    );
    a.len() == b.len()
        && a.iter().all(|(name, state)| {
            b.get(name)
                .is_some_and(|other| state_eq(state, other, CompareMode::CrossVariant))
        })
}

fn module_difference(
    expected: &CaseResult,
    found: &CaseResult,
    mode: CompareMode,
) -> Option<String> {
    let (left, right) = (&expected.module_data, &found.module_data);
    match mode {
        CompareMode::SameModule => {
            for (index, state) in left.changed.iter().enumerate() {
                match right.changed.get(index) {
                    Some(other) if state_eq(state, other, mode) => {}
                    _ => return Some(declared(state)),
                }
            }
            if let Some(extra) = right.changed.get(left.changed.len()) {
                return Some(declared(extra));
            }
            if left.undeclared.len() != right.undeclared.len()
                || left
                    .undeclared
                    .iter()
                    .zip(&right.undeclared)
                    .any(|(a, b)| !state_eq(a, b, mode))
            {
                let differing = right
                    .undeclared
                    .iter()
                    .find(|state| {
                        !left
                            .undeclared
                            .iter()
                            .any(|other| state_eq(state, other, mode))
                    })
                    .or_else(|| left.undeclared.first());
                return Some(format!(
                    "undeclared write at rva {:#x}",
                    differing.map_or(0, |state| state.rva)
                ));
            }
            None
        }
        CompareMode::CrossVariant => {
            let other_changes = |states: &[DataState]| {
                states
                    .iter()
                    .filter(|state| state.origin != Some(DataOrigin::Corpus))
                    .count()
            };
            if other_changes(&left.changed) != other_changes(&right.changed) {
                return Some("a non-corpus object changed".to_owned());
            }
            let (a, b) = (
                corpus_objects(&left.changed),
                corpus_objects(&right.changed),
            );
            for (name, state) in &a {
                if !b
                    .get(name)
                    .is_some_and(|other| state_eq(state, other, mode))
                {
                    return Some(format!("declared object {name}"));
                }
            }
            if let Some(name) = b.keys().find(|name| !a.contains_key(*name)) {
                return Some(format!("declared object {name}"));
            }
            if left.undeclared.len() != right.undeclared.len() {
                return Some("undeclared write".to_owned());
            }
            None
        }
    }
}

fn declared(state: &DataState) -> String {
    format!(
        "declared object {}",
        state
            .name
            .clone()
            .unwrap_or_else(|| format!("{:#x}", state.rva))
    )
}

/// Counts of outcomes, by a short label (`validated`, `diverge:events`,
/// `unavailable:baseline`, ...).
pub fn tally(outcomes: &[CaseOutcome]) -> BTreeMap<String, u32> {
    let mut counts = BTreeMap::new();
    for item in outcomes {
        let label = match &item.outcome {
            Outcome::Validated => "validated".to_owned(),
            Outcome::Diverge { field, .. } => format!(
                "diverge:{}",
                serde_json::to_value(field)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_default()
            ),
            Outcome::Unavailable { reason } => format!("unavailable:{reason}"),
            Outcome::Timeout => "timeout".to_owned(),
            Outcome::NotRun => "not_run".to_owned(),
        };
        *counts.entry(label).or_insert(0) += 1;
    }
    counts
}
