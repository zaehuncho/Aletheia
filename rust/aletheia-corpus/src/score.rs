//! The ordinary-code scorer (corpus WP8; ordinary-code corpus design
//! section 5; suite plan 22-engine-stages section 6.3, Tier 1 exit bar
//! items 1 and 2; CODEX-REVIEW.md WP8 and bus #556 decisions).
//!
//! [`score`] refuses to run unless the freeze record is accepted, its
//! sources match the loaded corpus ([`FreezeRecord::check_sources`]), and
//! the local toolchain id is the frozen one. It then scores exactly the
//! frozen `(identity, variant)` rows (every truth function of every frozen
//! variant, checked against the program's exports and the record's
//! totals) and gives each row one [`outcome::RowOutcome`], in the order of
//! design section 5:
//!
//! 1. `analysis_error{stage}` or `timeout` (30 s per function);
//! 2. `evidence_fallback{refusal}`: the typed `CRefusal`, refined by the
//!    operation kind at the refusal address ([`emit`]);
//! 3. `c_invalid{ast|origin|machine_identifier|signature}` ([`emit`]);
//!    `signature` (checked last, before any build): the C definition's
//!    result is `void` over a non-void frozen return, or narrower than it
//!    ([`emit::signature_issue`]), so a body that only leaves the right
//!    value in RAX can never validate;
//! 4. `recompile_error{od|o2}`: one translation unit per function, so a
//!    compile error names its function; a failed batch link is re-linked per
//!    function to attribute it ([`recompile`]);
//! 5. `oracle_unavailable{reason}`: no oracle or plan, a hook the harness
//!    does not provide ([`contract`]; an import hook the allowlist, the D2
//!    interposition, the pinned prototype, or the frozen DLL's own imports
//!    do not support, [`imports`]), a runner refusal, or any case the
//!    comparator could not decide, including missing cases;
//! 6. `diverge{od|o2,field}` with the first differing case;
//! 7. `validated`: every frozen case of the identity matched the native
//!    record at both recompile levels.
//!
//! Execution (outcomes 5 to 7) runs each identity on its own: the native
//! frozen DLL over exactly that identity's cases
//! ([`run_native_selected`]), and the candidate DLL of each recompile level
//! over the same selection and order, with the same arena base index and
//! the native run's restarts ([`run_candidate`]), in the oracle child with
//! the frozen plan, callbacks, and interposition; the frozen DLL is loaded
//! once more as the module copy that the runtime's memory hooks reach
//! ([`runtime`]), and whose interposed IAT slots the candidate's import
//! hooks call through the dispatch table the child fills (the candidate
//! itself has no import table). The two records are compared only with
//! [`compare_frozen`] against the accepted freeze record. Running one
//! identity at a time keeps a divergence in one function from shifting the
//! module or heap state another function sees.
//!
//! Every row runs twice (round 7, review part (a)): native and candidate at
//! the recorded arena base list ([`runner::ARENA_BASES`], whose bases all
//! have their low 43 bits zero), then native and candidate again at
//! [`runner::SECOND_ARENA_BASE`] (bits 16 to 42 non-zero, bit 31 set), and
//! (round 8) at [`runner::THIRD_ARENA_BASE`], the second's complement in
//! bits 23 to 46, so for any first base every bit an arena base decides
//! differs at one of them; a level validates only when every case matched
//! at every base ([`merge_bases`]),
//! so a result that depends on the low bits of an arena address can no
//! longer agree by construction.
//!
//! The output is the [`scorecard::Scorecard`] (format `aletheia.scorecard`
//! v1). Evidence (emitted C, build logs, oracle records) is written under
//! [`ScoreConfig::out_dir`].
//!
//! The scorer also checks, per candidate run, that the module copy the
//! runner reports lies wholly apart from the native run's module
//! ([`module_copy_issue`], `oracle_unavailable{module_copy:...}`), and
//! that both records were made by the embedded oracle child
//! (`oracle_unavailable{harness:child}` otherwise). The header pins the
//! exact scored sources as a git tree ([`tree::pin`]), the same when the
//! run starts and ends.
//!
//! **Non-identity callees** (round 6). A direct call whose target is not
//! a frozen identity (a static function such as `XXH32_finalize`) has a
//! defined path only where that callee's boundary is as well evidenced as
//! an identity's truth chunks. In the supplemental matching-PDB scorecard
//! it is: [`crate::identity::local_procedure`] reads the callee's
//! procedure from the verified matching PDB and checks it against the
//! frozen MAP and the image (one corpus procedure at the target RVA, not an
//! export, the MAP's symbol of the same object at that RVA by both address
//! forms, every chunk in `.text`, `.pdata` consistent). The callee then
//! runs through the same stages 1 to 3 as an identity (the decompiler with
//! the same PDB, its lift inside those chunks, the C subset), its
//! definition must be `func_<target rva>`, the harness must provide its
//! hooks, and it must build at both levels; it is linked into the same
//! candidate DLL (not exported) and the hook forwards to it. Its own direct
//! calls are followed the same way, to at most [`MAX_LOCAL_DEPTH`]
//! non-identity hops and [`MAX_LOCALS`] callees per variant; a cycle among
//! them is fine. The caller is refused (`oracle_unavailable{direct_call:
//! local_<what>:...}`) if any callee in its closure fails. The callee is
//! never a row: only the identity caller is scored, and its row names the
//! callees it ran with ([`scorecard::LocalCallee`]). In the headline
//! scorecard (no PDB) nothing but the decompiler's own proof would bound
//! such a callee, which is weaker than the truth chunks an identity has, so
//! the caller stays `oracle_unavailable{direct_call:not_identity}`.
//!
//! [`score_with_matching_pdb`] is the supplemental "with matching PDB"
//! scorecard (bus #686/#687): the same stages 1 to 7, with each frozen
//! variant's matching PDB passed to the decompiler after its GUID, age,
//! SHA-256, and the truth it gives are verified against the frozen build
//! ([`matching_pdb`]). Its format is
//! [`scorecard::SUPPLEMENTAL_FORMAT`]; it is never pooled with the
//! headline, which stays without a PDB.

pub mod baseline;
pub mod contract;
pub mod emit;
pub mod imports;
pub mod outcome;
pub mod provenance;
pub mod recompile;
pub mod runtime;
pub mod scorecard;
pub mod source_set;
pub mod subset;
pub mod t04_structure;
pub mod tree;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aletheia_core::analysis::AnalysisSnapshot;
use thiserror::Error;

use crate::build::hex;
use crate::build::msvc::{MsvcToolchain, ToolchainId};
use crate::build::sha256_hex;
use crate::freeze::{ACCEPTED, CORPUS_NAME, FreezeRecord, FrozenVariant, ordinary_variants};
use crate::identity::image::ImageLayout;
use crate::identity::pdb::Pdb;
use crate::inputs::InputPlan;
use crate::manifest::{Corpus, Export, Program};
use crate::oracle::compare::{CompareMode, compare_frozen};
use crate::oracle::job::JobLimits;
use crate::oracle::probe::ProbeDll;
use crate::oracle::record::OracleRecord;
use crate::oracle::runner::{
    self, CHILD_SOURCE, Candidate, DEFAULT_CASE_TIMEOUT, DEFAULT_LIMITS, DEFAULT_WALL,
    NativeSelection, OracleConfig, frozen_dll, run_candidate_located, run_native_located,
};
use crate::truth::{FunctionTruth, Truth};

use contract::{Contract, Family as HookFamily};
use emit::Emitted;
use outcome::{Level, LevelRun, RowEvidence, assign};
use recompile::Compiler;
use runtime::{BatchFunction, HookDefinition};
use scorecard::{CandidateBuild, Header, PdbIdentity, Scorecard, ScoredRow};

/// Bumped when the scorer changes what it records or how it decides.
/// Version 2: `c_invalid{signature}`, the decompiler identity, `/we4013`,
/// and the refusal of candidate DLLs with an import table. Version 3: the
/// import hook family through the oracle child's dispatch table
/// ([`imports`], [`runtime`]), typed `hook:import:<kind>` refusals, stubs
/// for refused harness hooks (so a refusal is reported as such, not as a
/// link error), and the build-time source identity ([`BUILD_IDENTITY`],
/// [`scorecard::Header::sources`]) that must equal the run-time one.
/// Version 4: the build provenance of the binary ([`provenance`],
/// [`scorecard::Header::provenance`]), `rust/test-support/corpus.rs` in the
/// source sets, and the image-address hook (`aletheia_image_address`,
/// [`contract::IMAGE_ADDRESS`], [`runtime`]) with the module copy loaded
/// away from the native run's module ([`Candidate::avoid_module_base`]).
/// Version 5 (round 5): stored image addresses compare by class only (no
/// module at its preferred base, module words in the memory digests and
/// compared in every mode), `c_invalid{construct:<kind>}`, the scorer's own
/// module-copy and oracle-child checks, the stricter binary provenance, the
/// exact tree pin ([`scorecard::Header::tree`]), and the supplemental
/// matching-PDB scorecard ([`score_with_matching_pdb`]). Version 6
/// (round 6): the positive C subset at stage 3 ([`subset`]), the contract
/// read from its tokens, non-identity callees in the supplemental scorecard
/// (the module documentation), the decompiler identity's `dirty` flag, the
/// supplemental coverage lines, and unverified registry packages. Version 7
/// (round 7): no system header in the emitted C's unit
/// ([`recompile::PRELUDE`]), `construct:macro_name` against the unit's
/// macro set ([`scorecard::Header::prelude_macros`]),
/// `construct:preprocessed` (`cl /E` must give back the checked tokens),
/// `construct:lvalue`, one meaning per name, and every row run at a second
/// arena base too ([`merge_bases`], [`scorecard::Header::arena_bases`]).
/// Version 8 (round 8): prelude type names refused as declared names
/// (`construct:type_name`), a third arena base ([`runner::THIRD_ARENA_BASE`];
/// [`scorecard::ArenaBases::extra`]), and `/we4700`.
pub const SCORER_VERSION: u32 = 8;

/// The source identity this binary was built from
/// (`identity_build.rs`, [`source_set::encode`] form).
pub const BUILD_IDENTITY: &str = env!("ALETHEIA_SCORER_BUILD_IDENTITY");

/// Refuses unless `run` (the source sets as they are now) is exactly
/// `built` (as they were when this binary was built): a scorecard must
/// name the sources its binary was built from.
pub fn check_build_identity(
    built: &[source_set::SourceSet],
    run: &[source_set::SourceSet],
) -> Result<(), ScoreError> {
    if built.len() != run.len() {
        return Err(ScoreError::Refused(format!(
            "the build identity has {} source sets, the tree {}",
            built.len(),
            run.len()
        )));
    }
    for (built, run) in built.iter().zip(run) {
        if built != run {
            return Err(ScoreError::Refused(format!(
                "{} differs from the build: built {} files {}, now {} files {} (rebuild the scorer from this tree)",
                run.path, built.files, built.sha256, run.files, run.sha256
            )));
        }
    }
    Ok(())
}

/// The run-time source sets of the tree at `root`, checked against
/// [`BUILD_IDENTITY`].
pub fn verified_sources(root: &Path) -> Result<Vec<source_set::SourceSet>, ScoreError> {
    let built = source_set::decode(BUILD_IDENTITY).map_err(ScoreError::Refused)?;
    let run = source_set::all(root).map_err(ScoreError::Refused)?;
    check_build_identity(&built, &run)?;
    Ok(run)
}

/// The frozen case ids of `export`, in plan order, from the frozen plan
/// (never from an oracle record, so a case missing from both records is
/// still missing).
pub fn planned_cases(plan: &InputPlan, export: &str) -> Vec<String> {
    plan.exports
        .iter()
        .find(|item| item.name == export)
        .map(|item| item.cases.iter().map(|case| case.id.clone()).collect())
        .unwrap_or_default()
}

/// The identity of the decompiler source a run scores: `HEAD` and a
/// SHA-256 over every tracked and untracked, not ignored, file under
/// `rust/aletheia-core` (`git ls-files --cached --others --exclude-standard`,
/// path-sorted; each file contributes `path NUL sha256 LF`, a tracked file
/// missing from the work tree `path NUL deleted LF`), computed when the run
/// starts and checked again when it ends. `dirty` (round 6) is whether the
/// scored `rust/aletheia-core` differs from `HEAD`'s: its object in `pin`
/// (the run's tree pin) is not `HEAD:rust/aletheia-core`. `HEAD` names the
/// last commit only; the reproducible identity is the tree pin
/// ([`scorecard::REPRODUCIBLE_IDENTITY`]). Two scorecards are comparable
/// only when this identity, the toolchain ids, and the harness digests are
/// equal; a reproduction on another build must build the scorer from the
/// same identity ([`BUILD_IDENTITY`] holds it, and [`score`] refuses when
/// the tree differs). Git runs read-only.
pub fn decompiler_identity(
    root: &Path,
    pin: &tree::TreePin,
) -> Result<scorecard::DecompilerIdentity, ScoreError> {
    let head = String::from_utf8_lossy(
        &source_set::git(root, &["rev-parse", "HEAD"]).map_err(ScoreError::Refused)?,
    )
    .trim()
    .to_owned();
    let set = source_set::source_set(root, source_set::SETS[0]).map_err(ScoreError::Refused)?;
    let committed = String::from_utf8_lossy(
        &source_set::git(root, &["rev-parse", &format!("{head}:{}", set.path)])
            .map_err(ScoreError::Refused)?,
    )
    .trim()
    .to_owned();
    let pinned = pin
        .paths
        .iter()
        .find(|path| path.path == set.path)
        .ok_or_else(|| ScoreError::Refused(format!("the tree pin holds no {}", set.path)))?;
    Ok(scorecard::DecompilerIdentity {
        head,
        dirty: pinned.object != committed,
        reproducible: scorecard::REPRODUCIBLE_IDENTITY.to_owned(),
        source: set.path,
        files: set.files,
        source_sha256: set.sha256,
    })
}

/// Why the scorer refused or failed as a whole (a row-level problem is an
/// outcome, never an error).
#[derive(Debug, Error)]
pub enum ScoreError {
    #[error("refused: {0}")]
    Refused(String),
    #[error("harness: {0}")]
    Harness(String),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// The frozen corpus and the tools a run uses.
#[derive(Debug, Clone, Copy)]
pub struct ScoreEnv<'a> {
    pub corpus: &'a Corpus,
    pub record: &'a FreezeRecord,
    pub toolchain: &'a MsvcToolchain,
    pub toolchain_id: &'a ToolchainId,
    /// The WP4 build cache (`ALETHEIA_CORPUS_DIR`) holding the frozen DLLs.
    pub cache_root: &'a Path,
}

/// How a run executes.
#[derive(Debug, Clone)]
pub struct ScoreConfig {
    pub python: PathBuf,
    pub probe: ProbeDll,
    /// Evidence and work directories (never read back into the scorecard).
    pub out_dir: PathBuf,
    pub function_timeout: Duration,
    pub limits: JobLimits,
    pub wall: Duration,
    pub case_timeout: Duration,
    /// Whether each candidate run is told to keep its module copy away
    /// from the native run's module ([`Candidate::avoid_module_base`]).
    /// Always `true` for a scorecard ([`score`] refuses otherwise); `false`
    /// only in the test that the scorer's own check
    /// ([`module_copy_issue`]) refuses a copy at the native base.
    pub avoid_native_module: bool,
}

impl ScoreConfig {
    /// The defaults: 30 s per function, the oracle runner's job limits.
    pub fn new(python: PathBuf, probe: ProbeDll, out_dir: PathBuf) -> Self {
        Self {
            python,
            probe,
            out_dir,
            function_timeout: emit::FUNCTION_TIMEOUT,
            limits: DEFAULT_LIMITS,
            wall: DEFAULT_WALL,
            case_timeout: DEFAULT_CASE_TIMEOUT,
            avoid_native_module: true,
        }
    }

    fn oracle(&self, work: &Path, bases: &[u64]) -> OracleConfig {
        OracleConfig {
            python: self.python.clone(),
            work_dir: work.to_path_buf(),
            probe: self.probe.clone(),
            limits: self.limits,
            wall: self.wall,
            case_timeout: self.case_timeout,
            arena_bases: bases.to_vec(),
        }
    }
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> ScoreError + '_ {
    move |source| ScoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The checks before any row is scored: the accepted freeze, its sources,
/// the toolchain, and the exact frozen row set. Returns each variant with
/// its truth, in record order.
pub fn frozen_rows(env: &ScoreEnv<'_>) -> Result<Vec<(FrozenVariant, Truth)>, ScoreError> {
    let record = env.record;
    if record.corpus != CORPUS_NAME {
        return Err(ScoreError::Refused(format!("corpus {}", record.corpus)));
    }
    if record.status != ACCEPTED {
        return Err(ScoreError::Refused(format!(
            "the freeze record is not accepted ({:?})",
            record.status
        )));
    }
    if env.toolchain_id.digest() != record.toolchain_id {
        return Err(ScoreError::Refused(format!(
            "the local toolchain id {} differs from the frozen {}",
            env.toolchain_id.digest(),
            record.toolchain_id
        )));
    }
    let mismatches = record
        .check_sources(env.corpus, env.toolchain_id)
        .map_err(|error| ScoreError::Refused(error.to_string()))?;
    if let Some(first) = mismatches.first() {
        return Err(ScoreError::Refused(format!(
            "{} source mismatches, first {}: {}",
            mismatches.len(),
            first.path,
            first.what
        )));
    }
    let expected: BTreeSet<String> = ordinary_variants(env.corpus)
        .iter()
        .map(ToString::to_string)
        .collect();
    let listed: Vec<String> = record
        .variants
        .iter()
        .map(|item| item.variant.to_string())
        .collect();
    let unique: BTreeSet<String> = listed.iter().cloned().collect();
    if unique.len() != listed.len() || unique != expected {
        return Err(ScoreError::Refused(
            "the frozen variants are not exactly the corpus's ordinary variants".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(record.variants.len());
    let mut rows = 0u32;
    for frozen in &record.variants {
        let truth = Truth::load(env.corpus.root().join(&frozen.truth.path))
            .map_err(|error| ScoreError::Refused(error.to_string()))?;
        let program = env
            .corpus
            .program(frozen.variant.program())
            .ok_or_else(|| ScoreError::Refused(format!("no program for {}", frozen.variant)))?;
        let names: Vec<&str> = truth
            .functions
            .iter()
            .map(|item| item.name.as_str())
            .collect();
        let unique: BTreeSet<&str> = names.iter().copied().collect();
        let exports: BTreeSet<&str> = program
            .exports
            .iter()
            .map(|item| item.name.as_str())
            .collect();
        if truth.variant != frozen.variant
            || names.len() != frozen.identities as usize
            || unique.len() != names.len()
            || unique != exports
        {
            return Err(ScoreError::Refused(format!(
                "{}: the truth functions are not exactly the frozen identities",
                frozen.variant
            )));
        }
        input_level(frozen)?;
        rows += frozen.identities;
        out.push((frozen.clone(), truth));
    }
    if rows != record.totals.rows || out.len() as u32 != record.totals.variants {
        return Err(ScoreError::Refused(format!(
            "{rows} rows over {} variants differ from the frozen totals",
            out.len()
        )));
    }
    Ok(out)
}

fn input_level(frozen: &FrozenVariant) -> Result<Level, ScoreError> {
    match frozen.variant.recipe() {
        "msvc-od-ord" => Ok(Level::Od),
        "msvc-o2-ord" => Ok(Level::O2),
        other => Err(ScoreError::Refused(format!("unknown recipe {other}"))),
    }
}

/// One row while it is being scored.
struct Row<'a> {
    function: &'a FunctionTruth,
    export: &'a Export,
    planned: Vec<String>,
    emitted: Emitted,
    contract: Option<Contract>,
    /// The harness refusal of the row's own C (shape, hook family).
    own: Option<String>,
    compile: [Option<Result<(), String>>; 2],
    objects: [Option<PathBuf>; 2],
    harness: Option<String>,
    runs: [Option<LevelRun>; 2],
}

/// The most non-identity hops from an identity a local callee may be
/// (round 6): an identity's direct callee is hop 1.
pub const MAX_LOCAL_DEPTH: usize = 4;
/// The most local callees one variant emits C for (round 6).
pub const MAX_LOCALS: usize = 16;

/// A non-identity callee whose C is ready to link (round 6): it passed
/// stages 1 to 3 at its PDB boundary, its contract reads with no harness
/// refusal, its definition is `func_<rva>`, and it built at both levels.
struct Local {
    procedure: crate::identity::LocalProcedure,
    contract: Contract,
    c_sha256: String,
    objects: [PathBuf; 2],
}

/// A discovered non-identity callee: ready, or why not (the caller's
/// refusal reason).
enum LocalState {
    Ready(Box<Local>),
    Failed(String),
}

/// Breadth-first discovery of non-identity callees (round 6): every RVA of
/// `roots` (hop 1) and every non-identity RVA `expand` reports a callee
/// calls (one hop further), each expanded once; an RVA past
/// [`MAX_LOCAL_DEPTH`] hops, or found after [`MAX_LOCALS`] were expanded,
/// is `limited()` and never expanded.
fn discover<T>(
    roots: impl IntoIterator<Item = u64>,
    mut expand: impl FnMut(u64) -> (T, Vec<u64>),
    limited: impl Fn() -> T,
) -> BTreeMap<u64, T> {
    let mut found = BTreeMap::new();
    let mut expanded = 0usize;
    let mut queue: VecDeque<(u64, usize)> = roots.into_iter().map(|rva| (rva, 1)).collect();
    while let Some((rva, depth)) = queue.pop_front() {
        if found.contains_key(&rva) {
            continue;
        }
        if depth > MAX_LOCAL_DEPTH || expanded >= MAX_LOCALS {
            found.insert(rva, limited());
            continue;
        }
        expanded += 1;
        let (state, next) = expand(rva);
        found.insert(rva, state);
        queue.extend(next.into_iter().map(|next| (next, depth + 1)));
    }
    found
}

/// The macro names of the emitted C's translation unit (round 7,
/// [`Compiler::macro_names`]), read once per run under the evidence
/// directory.
fn translation_macros(
    compiler: &Compiler,
    config: &ScoreConfig,
) -> Result<BTreeSet<String>, ScoreError> {
    let dir = config.out_dir.join("prelude");
    compiler.macro_names(&dir).map_err(|failure| {
        ScoreError::Harness(format!(
            "cl /E /d1PP of the prelude failed: {}\n{}",
            failure.codes, failure.log
        ))
    })
}

/// The last stage 3 checks that need the compiler (round 7): a name of
/// `source` that is a macro of its translation unit
/// ([`subset::macro_issue`]), then, at each level, `cl /E` of the unit
/// giving other tokens than the source
/// ([`Compiler::preprocessed_issue`]; a `cl /E` that fails is that too).
fn translation_issue(
    compiler: &Compiler,
    dir: &Path,
    stem: &str,
    source: &str,
    macros: &BTreeSet<String>,
) -> Result<Option<(contract::Construct, String)>, ScoreError> {
    if let Some(issue) = subset::macro_issue(source, macros) {
        return Ok(Some(issue));
    }
    for level in Level::ALL {
        let level_dir = dir.join(level.as_str());
        match compiler.preprocessed_issue(&level_dir, stem, source, level) {
            Ok(None) => {}
            Ok(Some(detail)) => return Ok(Some((contract::Construct::Preprocessed, detail))),
            Err(failure) => {
                return Ok(Some((
                    contract::Construct::Preprocessed,
                    format!("cl /E {} failed: {}", level.flag(), failure.codes),
                )));
            }
        }
    }
    Ok(None)
}

/// The reason tag of a stage 1 to 3 result that is not C.
fn emitted_reason(emitted: &Emitted) -> String {
    match emitted {
        Emitted::AnalysisError { stage, .. } => format!("analysis_error:{stage}"),
        Emitted::Timeout => "timeout".to_owned(),
        Emitted::Fallback { refusal } => format!("evidence_fallback:{refusal}"),
        Emitted::Invalid { kind, .. } => format!("c_invalid:{}", kind.as_str()),
        Emitted::C(_) => "c".to_owned(),
    }
}

/// One level's outcome over two arena bases (round 7; round 8 merges each
/// extra base in turn): the run so far (`first`) and the run at the extra
/// arena base `base` (`other`), case by case. A level that could not run at
/// one base is unavailable (`extra_arena:<reason>` for the extra one); the
/// two must hold the same cases in the same order (else
/// `extra_arena:cases`); each case keeps the first outcome unless it
/// validated there, and then takes the extra base's (a divergence there
/// names the base in its detail). So a case validates only when it matched
/// at every base.
pub fn merge_bases(
    first: Option<LevelRun>,
    other: Option<LevelRun>,
    base: u64,
) -> Option<LevelRun> {
    let unavailable = |reason: String| Some(LevelRun::Unavailable { reason });
    let (first, other) = match (first?, other) {
        (run @ LevelRun::Unavailable { .. }, _) => return Some(run),
        (_, None) => return unavailable("extra_arena:not_executed".to_owned()),
        (_, Some(LevelRun::Unavailable { reason })) => {
            return unavailable(format!("extra_arena:{reason}"));
        }
        (LevelRun::Compared(first), Some(LevelRun::Compared(other))) => (first, other),
    };
    if first.len() != other.len()
        || first
            .iter()
            .zip(&other)
            .any(|(left, right)| left.case != right.case || left.export != right.export)
    {
        return unavailable("extra_arena:cases".to_owned());
    }
    let merged = first
        .into_iter()
        .zip(other)
        .map(|(left, right)| {
            if left.outcome != crate::oracle::compare::Outcome::Validated {
                return left;
            }
            let outcome = match right.outcome {
                crate::oracle::compare::Outcome::Diverge { field, detail } => {
                    crate::oracle::compare::Outcome::Diverge {
                        field,
                        detail: format!("at the extra arena base {base:#x}: {detail}"),
                    }
                }
                crate::oracle::compare::Outcome::Unavailable { reason } => {
                    crate::oracle::compare::Outcome::Unavailable {
                        reason: format!("extra_arena:{reason}"),
                    }
                }
                other => other,
            };
            crate::oracle::compare::CaseOutcome { outcome, ..right }
        })
        .collect();
    Some(LevelRun::Compared(merged))
}

/// Why a candidate run's module copy (loaded at `copy`) cannot be compared
/// with the native run (its module at `native`), both `size` bytes: the
/// two must be located and wholly apart, so an image address agrees only
/// through its class (module and RVA), never as a raw value.
pub fn module_copy_issue(
    native: Option<u64>,
    copy: Option<u64>,
    size: u64,
) -> Option<&'static str> {
    let (Some(native), Some(copy)) = (native, copy) else {
        return Some("module_copy:unlocated");
    };
    let apart = native.checked_add(size).is_some_and(|end| end <= copy)
        || copy.checked_add(size).is_some_and(|end| end <= native);
    (!apart).then_some("module_copy:native_base")
}

/// Whether a record was made by the oracle child this binary embeds.
fn embedded_child(record: &OracleRecord) -> bool {
    record.harness.child_sha256 == sha256_hex(CHILD_SOURCE.as_bytes())
}

/// Scores every frozen row and returns the scorecard.
pub fn score(env: &ScoreEnv<'_>, config: &ScoreConfig) -> Result<Scorecard, ScoreError> {
    run_scorecard(env, config, false)
}

/// The supplemental "with matching PDB" scorecard: every frozen row through
/// the same stages 1 to 7 as [`score`], with the frozen variant's matching
/// PDB ([`matching_pdb`]) passed to the decompiler
/// ([`emit::emit_with_pdb`]). Its own format, label, PDB identities, and
/// counts ([`scorecard::build_supplemental`]); never pooled with the
/// headline.
pub fn score_with_matching_pdb(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
) -> Result<Scorecard, ScoreError> {
    run_scorecard(env, config, true)
}

/// The matching PDB of `frozen`, verified against the frozen build before
/// use: the PDB the WP4 build cache holds beside the frozen DLL (whose
/// SHA-256 is the frozen one), named by the DLL's CodeView record and with
/// its GUID and age; the cache's MAP is the frozen one; and the WP5
/// extractor gives exactly the frozen truth from the DLL, this PDB, and the
/// MAP. Its bytes are written to `<out>/<variant>/matching.pdb`, the file
/// the decompiler reads, and the identity is returned with that path.
pub fn matching_pdb(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    frozen: &FrozenVariant,
) -> Result<(PdbIdentity, PathBuf), ScoreError> {
    let variant = &frozen.variant;
    let refuse = |what: String| ScoreError::Refused(format!("{variant}: matching PDB: {what}"));
    let dll = frozen_dll(
        env.corpus,
        env.record,
        variant,
        env.toolchain,
        env.toolchain_id,
        env.cache_root,
    )
    .map_err(|error| refuse(error.to_string()))?;
    let dll_bytes = fs::read(&dll).map_err(io(&dll))?;
    let pdb_path = dll.with_extension("pdb");
    let pdb_name = pdb_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let pdb_bytes = fs::read(&pdb_path).map_err(io(&pdb_path))?;
    let map_path = dll.with_extension("map");
    let map_bytes = fs::read(&map_path).map_err(io(&map_path))?;
    let identity = verify_matching_pdb(
        env.corpus, frozen, &dll_bytes, &pdb_name, &pdb_bytes, &map_bytes,
    )
    .map_err(refuse)?;
    let dir = config.out_dir.join(variant.to_string());
    fs::create_dir_all(&dir).map_err(io(&dir))?;
    let copy = dir.join("matching.pdb");
    fs::write(&copy, &pdb_bytes).map_err(io(&copy))?;
    Ok((identity, copy))
}

/// The checks of [`matching_pdb`] on the bytes of the frozen DLL, the PDB
/// (`pdb_name` is its file name in the build cache), and the MAP: the DLL
/// is the frozen one; its CodeView record names `pdb_name` with the PDB's
/// GUID and age; the MAP is the frozen one; and the WP5 extractor gives
/// exactly the frozen truth from the three. Returns the PDB's identity.
pub fn verify_matching_pdb(
    corpus: &Corpus,
    frozen: &FrozenVariant,
    dll: &[u8],
    pdb_name: &str,
    pdb: &[u8],
    map: &[u8],
) -> Result<PdbIdentity, String> {
    if sha256_hex(dll) != frozen.dll_sha256 {
        return Err("the DLL is not the frozen one".to_owned());
    }
    let (guid, age, named) = provenance::codeview(dll)?;
    let named_file = provenance::normalize(&named)
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_owned();
    if !named_file.eq_ignore_ascii_case(pdb_name) {
        return Err(format!(
            "the DLL names {named_file}, the build cache holds {pdb_name}"
        ));
    }
    if pdb.len() > crate::identity::pdb::MAX_PDB_BYTES {
        return Err("larger than the PDB reader's limit".to_owned());
    }
    let info = Pdb::parse(pdb)
        .and_then(|parsed| parsed.info())
        .map_err(|error| error.to_string())?;
    if info.guid != guid || info.age != age {
        return Err(format!(
            "GUID {} age {} is not the DLL's GUID {} age {age}",
            hex(&info.guid),
            info.age,
            hex(&guid)
        ));
    }
    if sha256_hex(map) != frozen.map_sha256 {
        return Err("the build cache's MAP is not the frozen one".to_owned());
    }
    let extraction = crate::identity::extract(
        corpus,
        &frozen.variant,
        crate::identity::VariantFiles { dll, pdb, map },
    )
    .map_err(|error| error.to_string())?;
    let truth_sha256 = sha256_hex(&extraction.truth_bytes());
    if truth_sha256 != frozen.truth.sha256 {
        return Err(format!(
            "it gives truth {truth_sha256}, not the frozen {}",
            frozen.truth.sha256
        ));
    }
    Ok(PdbIdentity {
        variant: frozen.variant.to_string(),
        guid: hex(&guid),
        age,
        sha256: sha256_hex(pdb),
        bytes: pdb.len() as u64,
        truth_sha256,
    })
}

/// [`score`] (`matching: false`) or [`score_with_matching_pdb`].
fn run_scorecard(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    matching: bool,
) -> Result<Scorecard, ScoreError> {
    if !config.avoid_native_module {
        return Err(ScoreError::Refused(
            "a scorecard keeps every module copy away from the native module".to_owned(),
        ));
    }
    let variants = frozen_rows(env)?;
    // The binary must be built from exactly this tree's sources, and what
    // was compiled into it must be those sources (review M1).
    let sources = verified_sources(env.corpus.root())?;
    // A scorecard binary is a non-incremental build: every checksum its PDB
    // holds is of a file as it is now (no reused object's older checksum).
    let built =
        provenance::verify_running_binary(env.corpus.root()).map_err(ScoreError::Refused)?;
    provenance::require_exact(&built).map_err(ScoreError::Refused)?;
    // The exact scored sources, as a git tree (round 5).
    let tree = tree::pin(env.corpus.root()).map_err(ScoreError::Refused)?;
    let decompiler = decompiler_identity(env.corpus.root(), &tree)?;
    if (
        decompiler.source.as_str(),
        decompiler.files,
        decompiler.source_sha256.as_str(),
    ) != (
        sources[0].path.as_str(),
        sources[0].files,
        sources[0].sha256.as_str(),
    ) {
        return Err(ScoreError::Refused(
            "the aletheia-core source changed while the identity was read".to_owned(),
        ));
    }
    fs::create_dir_all(&config.out_dir).map_err(io(&config.out_dir))?;
    let compiler = Compiler::new(env.toolchain).map_err(ScoreError::Harness)?;
    let macros = translation_macros(&compiler, config)?;
    let mut rows = Vec::new();
    let mut candidates = Vec::new();
    let mut pdbs = Vec::new();
    let mut harness: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (frozen, truth) in &variants {
        let pdb = if matching {
            Some(matching_pdb(env, config, frozen)?)
        } else {
            None
        };
        let (scored, built) = score_variant(
            env,
            config,
            &compiler,
            frozen,
            truth,
            &mut harness,
            None,
            pdb.as_ref().map(|(_, path)| path.as_path()),
            None,
            None,
            &macros,
        )?;
        if let Some((identity, copy)) = pdb {
            // The decompiler read exactly the verified bytes.
            let after = fs::read(&copy).map_err(io(&copy))?;
            if sha256_hex(&after) != identity.sha256 {
                return Err(ScoreError::Refused(format!(
                    "{}: the matching PDB changed during the run",
                    frozen.variant
                )));
            }
            pdbs.push(identity);
        }
        rows.extend(scored);
        candidates.extend(built);
    }
    let header = Header {
        corpus: CORPUS_NAME.to_owned(),
        producer: "aletheia".to_owned(),
        scorer_version: SCORER_VERSION,
        manifest_sha256: env.record.manifest_sha256.clone(),
        freeze_sha256: sha256_hex(&env.record.to_bytes()),
        toolchain_ids: [
            ("corpus".to_owned(), env.record.toolchain_id.clone()),
            ("recompile".to_owned(), env.toolchain_id.digest()),
        ]
        .into(),
        harness: harness
            .into_iter()
            .map(|(key, values)| (key, values.into_iter().collect()))
            .collect(),
        decompiler: decompiler.clone(),
        sources: sources
            .iter()
            .map(|set| scorecard::SourceDigest {
                path: set.path.clone(),
                files: set.files,
                sha256: set.sha256.clone(),
            })
            .collect(),
        provenance: built.clone(),
        tree: tree.clone(),
        function_timeout_seconds: config.function_timeout.as_secs(),
        instruction_count: emit::INSTRUCTION_COUNT,
        prelude_macros: macros.iter().cloned().collect(),
        arena_bases: scorecard::ArenaBases {
            first: runner::ARENA_BASES
                .iter()
                .map(|base| format!("{base:#018x}"))
                .collect(),
            extra: runner::EXTRA_ARENA_BASES
                .iter()
                .map(|base| format!("{base:#018x}"))
                .collect(),
        },
    };
    // The sources the identity names must not have moved while scoring.
    let pinned = tree::pin(env.corpus.root()).map_err(ScoreError::Refused)?;
    if decompiler_identity(env.corpus.root(), &pinned)? != decompiler {
        return Err(ScoreError::Refused(
            "the aletheia-core source changed during the run".to_owned(),
        ));
    }
    let after = source_set::all(env.corpus.root()).map_err(ScoreError::Refused)?;
    check_build_identity(&sources, &after)?;
    if provenance::verify_running_binary(env.corpus.root()).map_err(ScoreError::Refused)? != built {
        return Err(ScoreError::Refused(
            "the scorer binary's provenance changed during the run".to_owned(),
        ));
    }
    if pinned != tree {
        return Err(ScoreError::Refused(format!(
            "the scored tree changed during the run: {} at the start, {} at the end",
            tree.tree, pinned.tree
        )));
    }
    Ok(if matching {
        scorecard::build_supplemental(header, pdbs, rows, candidates)
    } else {
        scorecard::build(header, rows, candidates)
    })
}

/// Scores only the identities of `chosen` in `variant`, with the given
/// stage 1 to 3 results in place of the decompiler's, through the same
/// stages 4 to 7 as [`score`]. For tests of the later stages (a
/// deliberately wrong C body, a body that builds at one level only); never
/// part of a scorecard.
pub fn score_rows(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    variant: &str,
    chosen: &BTreeMap<String, Emitted>,
) -> Result<(Vec<ScoredRow>, Vec<CandidateBuild>), ScoreError> {
    score_rows_selected(env, config, variant, chosen, None)
}

/// [`score_rows`] over only the frozen cases `cases` names per identity
/// (in plan order; an identity it does not name runs every case), on both
/// the native and the candidate side. For tests of one case's behavior (a
/// stand-in that reproduces one native case); never part of a scorecard.
pub fn score_rows_selected(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    variant: &str,
    chosen: &BTreeMap<String, Emitted>,
    cases: Option<&BTreeMap<String, Vec<String>>>,
) -> Result<(Vec<ScoredRow>, Vec<CandidateBuild>), ScoreError> {
    let variants = frozen_rows(env)?;
    let (frozen, truth) = variants
        .iter()
        .find(|(frozen, _)| frozen.variant.to_string() == variant)
        .ok_or_else(|| ScoreError::Refused(format!("{variant} is not frozen")))?;
    if let Some(name) = chosen.keys().find(|name| {
        !truth
            .functions
            .iter()
            .any(|function| function.name == **name)
    }) {
        return Err(ScoreError::Refused(format!(
            "{name} is not an identity of {variant}"
        )));
    }
    fs::create_dir_all(&config.out_dir).map_err(io(&config.out_dir))?;
    let compiler = Compiler::new(env.toolchain).map_err(ScoreError::Harness)?;
    let macros = translation_macros(&compiler, config)?;
    let mut harness = BTreeMap::new();
    score_variant(
        env,
        config,
        &compiler,
        frozen,
        truth,
        &mut harness,
        Some(chosen),
        None,
        cases,
        None,
        &macros,
    )
}

/// Every frozen row of `variant` through stages 1 to 7 exactly as a
/// scorecard scores it (the decompiler's C, no stand-in; with the matching
/// PDB when `matching`), with `extra_macros` added to the unit's macro set
/// (round 8, for the test that the decompiler path runs the translation
/// checks: an injected name must refuse the rows that use it). Never part
/// of a scorecard.
pub fn score_variant_decompiled(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    variant: &str,
    matching: bool,
    extra_macros: &BTreeSet<String>,
) -> Result<(Vec<ScoredRow>, Vec<CandidateBuild>), ScoreError> {
    let variants = frozen_rows(env)?;
    let (frozen, truth) = variants
        .iter()
        .find(|(frozen, _)| frozen.variant.to_string() == variant)
        .ok_or_else(|| ScoreError::Refused(format!("{variant} is not frozen")))?;
    fs::create_dir_all(&config.out_dir).map_err(io(&config.out_dir))?;
    let pdb = if matching {
        Some(matching_pdb(env, config, frozen)?.1)
    } else {
        None
    };
    let compiler = Compiler::new(env.toolchain).map_err(ScoreError::Harness)?;
    let mut macros = translation_macros(&compiler, config)?;
    macros.extend(extra_macros.iter().cloned());
    let mut harness = BTreeMap::new();
    score_variant(
        env,
        config,
        &compiler,
        frozen,
        truth,
        &mut harness,
        None,
        pdb.as_deref(),
        None,
        None,
        &macros,
    )
}

/// [`score_rows`] as the supplemental scorecard runs (round 6): the
/// variant's matching PDB verified ([`matching_pdb`]) and passed to the
/// decompiler for every non-identity callee, whose boundary comes from it
/// ([`crate::identity::local_procedure`]); a callee whose RVA `locals`
/// names takes that stage 1 to 3 result in place of the decompiler's (for
/// tests of a deliberately wrong callee body; its boundary is still
/// established and checked). `cases` selects frozen cases as for
/// [`score_rows_selected`]. Never part of a scorecard.
pub fn score_rows_with_matching_pdb(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    variant: &str,
    chosen: &BTreeMap<String, Emitted>,
    locals: &BTreeMap<u64, Emitted>,
    cases: Option<&BTreeMap<String, Vec<String>>>,
) -> Result<(Vec<ScoredRow>, Vec<CandidateBuild>), ScoreError> {
    let variants = frozen_rows(env)?;
    let (frozen, truth) = variants
        .iter()
        .find(|(frozen, _)| frozen.variant.to_string() == variant)
        .ok_or_else(|| ScoreError::Refused(format!("{variant} is not frozen")))?;
    if let Some(name) = chosen.keys().find(|name| {
        !truth
            .functions
            .iter()
            .any(|function| function.name == **name)
    }) {
        return Err(ScoreError::Refused(format!(
            "{name} is not an identity of {variant}"
        )));
    }
    fs::create_dir_all(&config.out_dir).map_err(io(&config.out_dir))?;
    let (_, pdb) = matching_pdb(env, config, frozen)?;
    let compiler = Compiler::new(env.toolchain).map_err(ScoreError::Harness)?;
    let macros = translation_macros(&compiler, config)?;
    let mut harness = BTreeMap::new();
    score_variant(
        env,
        config,
        &compiler,
        frozen,
        truth,
        &mut harness,
        Some(chosen),
        Some(&pdb),
        cases,
        Some(locals),
        &macros,
    )
}

#[allow(clippy::too_many_arguments)]
fn score_variant(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    compiler: &Compiler,
    frozen: &FrozenVariant,
    truth: &Truth,
    harness: &mut BTreeMap<String, BTreeSet<String>>,
    chosen: Option<&BTreeMap<String, Emitted>>,
    pdb: Option<&Path>,
    cases: Option<&BTreeMap<String, Vec<String>>>,
    chosen_locals: Option<&BTreeMap<u64, Emitted>>,
    macros: &BTreeSet<String>,
) -> Result<(Vec<ScoredRow>, Vec<CandidateBuild>), ScoreError> {
    let variant = &frozen.variant;
    let level_of_input = input_level(frozen)?;
    let program: &Program = env
        .corpus
        .program(variant.program())
        .ok_or_else(|| ScoreError::Refused(format!("no program for {variant}")))?;
    let frozen_program = env
        .record
        .programs
        .iter()
        .find(|item| item.id == program.id)
        .ok_or_else(|| ScoreError::Refused(format!("no frozen program for {variant}")))?;
    let plan = InputPlan::load(env.corpus.root().join(&frozen_program.inputs.path))
        .map_err(|error| ScoreError::Refused(error.to_string()))?;
    let dll = frozen_dll(
        env.corpus,
        env.record,
        variant,
        env.toolchain,
        env.toolchain_id,
        env.cache_root,
    )
    .map_err(|error| ScoreError::Refused(format!("{variant}: {error}")))?;
    let bytes = fs::read(&dll).map_err(io(&dll))?;
    if sha256_hex(&bytes) != frozen.dll_sha256 {
        return Err(ScoreError::Refused(format!("{variant}: DLL hash")));
    }
    let layout =
        ImageLayout::parse(&bytes).map_err(|error| ScoreError::Refused(error.to_string()))?;
    let (base, size) = (layout.image_base, u64::from(layout.size_of_image));
    let executable = runtime::executable_ranges(&layout.sections);
    // The frozen DLL's own imports: an import hook must name one, so the
    // candidate shares its interposed IAT slot in the oracle child.
    let module_imports = imports::image_imports(&bytes)
        .map_err(|error| ScoreError::Refused(format!("{variant}: imports: {error}")))?;
    let raw = pdb.map(|_| bytes.clone());
    let snapshot = AnalysisSnapshot::from_bytes(bytes);
    let variant_dir = config.out_dir.join(variant.to_string());

    // Stages 1 to 4 per row.
    let mut rows: Vec<Row<'_>> = Vec::with_capacity(truth.functions.len());
    for function in &truth.functions {
        let emitted = match (chosen, pdb, &raw) {
            (None, Some(pdb), Some(raw)) => {
                emit::emit_with_pdb(raw, pdb, function, config.function_timeout)
            }
            (None, _, _) => emit::emit(&snapshot, function, config.function_timeout),
            (Some(map), _, _) => match map.get(&function.name) {
                Some(emitted) => emitted.clone(),
                None => continue,
            },
        };
        let export = program
            .exports
            .iter()
            .find(|item| item.name == function.name)
            .ok_or_else(|| ScoreError::Refused(format!("{}: no export", function.name)))?;
        let selected = cases.and_then(|cases| cases.get(&function.name));
        let planned: Vec<String> = planned_cases(&plan, &function.name)
            .into_iter()
            .filter(|case| selected.is_none_or(|wanted| wanted.contains(case)))
            .collect();
        if selected.is_some_and(|wanted| wanted.len() != planned.len()) {
            return Err(ScoreError::Refused(format!(
                "{}: a selected case is not a frozen case",
                function.name
            )));
        }
        let mut row = Row {
            function,
            export,
            planned,
            emitted,
            contract: None,
            own: None,
            compile: [None, None],
            objects: [None, None],
            harness: None,
            runs: [None, None],
        };
        if let Emitted::C(c) = &row.emitted {
            let c_dir = variant_dir.join("c");
            fs::create_dir_all(&c_dir).map_err(io(&c_dir))?;
            let path = c_dir.join(format!("{}.c", function.name));
            fs::write(&path, &c.source).map_err(io(&path))?;
            // Round 7: no name of the C is a macro of its translation unit,
            // and `cl /E` gives back exactly the tokens the subset checked
            // (the decompiler's C; a test's stand-in may use the macros).
            if chosen.is_none()
                && let Some((construct, detail)) = translation_issue(
                    compiler,
                    &variant_dir.join("build"),
                    &format!("pp_{:x}", function.rva),
                    &c.source,
                    macros,
                )?
            {
                row.emitted = Emitted::Invalid {
                    kind: emit::Invalid::Construct(construct),
                    detail,
                };
                rows.push(row);
                continue;
            }
            match contract::read(&c.source, base, size) {
                Ok(read) => {
                    row.own = contract::harness_refusal(&read, &module_imports);
                    row.contract = Some(read);
                }
                Err(detail) => row.own = Some(format!("hook:shape:{detail}")),
            }
            // Outcome 3, last check: the C result must carry the frozen
            // return (a void body that leaves the right value in RAX must
            // never validate).
            let issue = row.contract.as_ref().and_then(|contract| {
                emit::signature_issue(&export.signature.returns, &contract.definition.result)
            });
            if let Some(detail) = issue {
                row.emitted = Emitted::Invalid {
                    kind: emit::Invalid::Signature,
                    detail,
                };
                row.contract = None;
                row.own = None;
                rows.push(row);
                continue;
            }
            let unit = recompile::unit(&c.source);
            for level in Level::ALL {
                let dir = variant_dir.join("build").join(level.as_str());
                let stem = format!("f_{:x}", function.rva);
                match compiler.compile(&dir, &stem, &unit, level) {
                    Ok(object) => {
                        row.compile[level.index()] = Some(Ok(()));
                        row.objects[level.index()] = Some(object);
                    }
                    Err(failure) => {
                        row.compile[level.index()] =
                            Some(Err(format!("compile:{}", failure.codes)));
                    }
                }
            }
        }
        rows.push(row);
    }

    // Round 6: the non-identity callees, with the matching PDB only.
    let locals: BTreeMap<u64, LocalState> = match (pdb, &raw) {
        (Some(pdb_path), Some(raw)) => {
            let pdb_bytes = fs::read(pdb_path).map_err(io(pdb_path))?;
            let map_path = dll.with_extension("map");
            let map_bytes = fs::read(&map_path).map_err(io(&map_path))?;
            if sha256_hex(&map_bytes) != frozen.map_sha256 {
                return Err(ScoreError::Refused(format!(
                    "{variant}: the build cache's MAP is not the frozen one"
                )));
            }
            let identities: BTreeSet<u64> = truth
                .functions
                .iter()
                .map(|function| function.rva)
                .collect();
            let callees = |contract: &Contract| -> Vec<u64> {
                direct_hooks(Some(contract))
                    .filter_map(|hook| hook.target_rva)
                    .filter(|rva| !identities.contains(rva))
                    .collect()
            };
            let roots: Vec<u64> = rows
                .iter()
                .filter_map(|row| row.contract.as_ref())
                .flat_map(&callees)
                .collect();
            let files = crate::identity::VariantFiles {
                dll: raw,
                pdb: &pdb_bytes,
                map: &map_bytes,
            };
            let mut failure = None;
            let found = discover(
                roots,
                |rva| match local_callee(
                    env,
                    config,
                    compiler,
                    frozen,
                    files,
                    pdb_path,
                    rva,
                    (base, size),
                    &module_imports,
                    chosen_locals.and_then(|locals| locals.get(&rva)),
                    macros,
                ) {
                    Ok(LocalState::Ready(local)) => {
                        let next = callees(&local.contract);
                        (LocalState::Ready(local), next)
                    }
                    Ok(failed) => (failed, Vec::new()),
                    Err(error) => {
                        failure.get_or_insert(error);
                        (LocalState::Failed("harness".to_owned()), Vec::new())
                    }
                },
                || LocalState::Failed("direct_call:local_limit".to_owned()),
            );
            if let Some(error) = failure {
                return Err(error);
            }
            found
        }
        _ => BTreeMap::new(),
    };

    // Stage 4, link: the batch is every row whose C compiled at both levels
    // and whose definition the contract reads; a failed link is attributed
    // per function and the batch rebuilt without the failing ones.
    let mut batch: BTreeSet<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            row.contract.is_some() && row.compile.iter().all(|item| matches!(item, Some(Ok(()))))
        })
        .map(|(index, _)| index)
        .collect();
    let mut dlls: [Option<LinkedCandidate>; 2] = [None, None];
    'link: loop {
        let refused = harness_refusals(&rows, &batch, &locals);
        for level in Level::ALL {
            let dir = variant_dir.join("build").join(level.as_str());
            if batch.is_empty() {
                dlls[level.index()] = None;
                continue;
            }
            let members: Vec<usize> = batch.iter().copied().collect();
            match link_batch(
                compiler,
                &dir,
                "candidate",
                &rows,
                &members,
                &batch,
                &locals,
                &module_imports,
                (base, size, executable.as_slice()),
                level,
            )? {
                Ok((dll, dispatch)) => {
                    let bytes = fs::read(&dll).map_err(io(&dll))?;
                    dlls[level.index()] = Some(LinkedCandidate {
                        sha256: sha256_hex(&bytes),
                        dll,
                        dispatch,
                    });
                }
                Err(failure) => {
                    let mut failing = Vec::new();
                    for &index in &members {
                        let alone = BTreeSet::from([index]);
                        let stem = format!("alone_{:x}", rows[index].function.rva);
                        if let Err(single) = link_batch(
                            compiler,
                            &dir,
                            &stem,
                            &rows,
                            &[index],
                            &alone,
                            &locals,
                            &module_imports,
                            (base, size, executable.as_slice()),
                            level,
                        )? {
                            failing.push((index, single.codes));
                        }
                    }
                    if failing.is_empty() {
                        for &index in &members {
                            rows[index].compile[level.index()] =
                                Some(Err(format!("batch_link:{}", failure.codes)));
                        }
                        batch.clear();
                    } else {
                        for (index, codes) in failing {
                            rows[index].compile[level.index()] = Some(Err(format!("link:{codes}")));
                            batch.remove(&index);
                        }
                    }
                    continue 'link;
                }
            }
        }
        for (index, reason) in refused {
            rows[index].harness = Some(reason);
        }
        break;
    }
    let members: Vec<usize> = batch.iter().copied().collect();
    let linked_locals = local_closure(&rows, &members, &locals).len() as u32;
    let mut built = Vec::new();
    for level in Level::ALL {
        built.push(CandidateBuild {
            variant: variant.to_string(),
            level,
            functions: batch.len() as u32,
            local_callees: linked_locals,
            dll_sha256: dlls[level.index()]
                .as_ref()
                .map(|linked| linked.sha256.clone()),
        });
    }

    // Stages 5 to 7: execute each runnable row on its own.
    for &index in &batch {
        let row = &rows[index];
        if row.harness.is_some() || !row.export.oracle || row.planned.is_empty() {
            continue;
        }
        let name = row.export.name.clone();
        let work = variant_dir.join("work").join(&name);
        let records = variant_dir.join("records");
        fs::create_dir_all(&records).map_err(io(&records))?;
        let case_filter: Option<Vec<(String, String)>> =
            cases.and_then(|cases| cases.get(&name)).map(|_| {
                row.planned
                    .iter()
                    .map(|case| (name.clone(), case.clone()))
                    .collect()
            });
        // Round 7 and 8: native and candidate at the recorded base list,
        // then both again at each extra arena base; a level validates only
        // when it matches at every one ([`merge_bases`]).
        let mut sets = vec![(String::new(), runner::ARENA_BASES.to_vec())];
        for (index, base) in runner::EXTRA_ARENA_BASES.iter().enumerate() {
            sets.push((format!(".base{}", index + 2), vec![*base]));
        }
        let mut at_base = Vec::with_capacity(sets.len());
        for (tag, bases) in &sets {
            at_base.push(execute_row(
                env,
                config,
                variant,
                &dll,
                size,
                (&name, case_filter.clone()),
                &dlls,
                (&work, &records, tag, bases),
                harness,
            )?);
        }
        let mut runs = at_base[0].clone();
        for (extra, base) in at_base[1..].iter().zip(runner::EXTRA_ARENA_BASES) {
            for level in Level::ALL {
                let index = level.index();
                runs[index] = merge_bases(runs[index].take(), extra[index].clone(), base);
            }
        }
        rows[index].runs = runs;
    }

    // The local callees each row that ran was linked with (round 6).
    let ran_with: Vec<Vec<scorecard::LocalCallee>> = (0..rows.len())
        .map(|index| {
            if !batch.contains(&index) || rows[index].harness.is_some() {
                return Vec::new();
            }
            local_closure(&rows, &[index], &locals)
                .into_iter()
                .filter_map(|rva| match locals.get(&rva) {
                    Some(LocalState::Ready(local)) => Some(scorecard::LocalCallee {
                        rva,
                        name: local.procedure.name.clone(),
                        chunks: local.procedure.chunks.clone(),
                        c_sha256: local.c_sha256.clone(),
                    }),
                    _ => None,
                })
                .collect()
        })
        .collect();
    let scored = rows
        .into_iter()
        .zip(ran_with)
        .map(|(row, local_callees)| {
            let evidence = RowEvidence {
                emitted: row.emitted.clone(),
                compile: row.compile.clone(),
                oracle: row.export.oracle,
                planned: row.planned.clone(),
                harness: row.harness.clone().or(row.own.clone()),
                runs: row.runs.clone(),
            };
            let outcome = assign(&evidence);
            let tested_on = match outcome {
                outcome::RowOutcome::Validated { cases } => Some(format!(
                    "tested on {cases} inputs (recompiled at /Od and /O2)"
                )),
                _ => None,
            };
            let c_sha256 = match &row.emitted {
                Emitted::C(c) => Some(sha256_hex(c.source.as_bytes())),
                _ => None,
            };
            ScoredRow {
                variant: variant.to_string(),
                program: program.id.clone(),
                export: row.export.name.clone(),
                family: row.export.family,
                input_level: level_of_input,
                rva: row.function.rva,
                planned_cases: row.planned.len() as u32,
                outcome,
                tested_on,
                c_sha256,
                local_callees,
            }
        })
        .collect();
    Ok((scored, built))
}

/// Stages 1 to 4 of the non-identity callee at `rva` (round 6, the module
/// documentation): its boundary from the verified matching PDB and the
/// frozen MAP, the decompiler's C at that boundary (or `chosen`, a test's
/// stand-in), the contract and harness checks, and the build at both
/// levels. `Ok(Failed)` is the reason its callers are refused; `Err` is a
/// harness error.
#[allow(clippy::too_many_arguments)]
fn local_callee(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    compiler: &Compiler,
    frozen: &FrozenVariant,
    files: crate::identity::VariantFiles<'_>,
    pdb: &Path,
    rva: u64,
    (base, size): (u64, u64),
    module_imports: &BTreeSet<(String, String)>,
    chosen: Option<&Emitted>,
    macros: &BTreeSet<String>,
) -> Result<LocalState, ScoreError> {
    let failed = |reason: String| Ok(LocalState::Failed(reason));
    let procedure = match crate::identity::local_procedure(env.corpus, &frozen.variant, files, rva)
    {
        Ok(procedure) => procedure,
        Err(error) => return failed(format!("direct_call:local_boundary:{}", error.code())),
    };
    let truth = FunctionTruth {
        name: procedure.name.clone(),
        rva,
        chunks: procedure.chunks.clone(),
        library: None,
        convention: None,
        params: Vec::new(),
        return_type: None,
        noreturn: None,
        frame_size: None,
        locals: Vec::new(),
        inlinees: Vec::new(),
        confidence: crate::truth::Confidence::Exact,
        source: crate::truth::TruthSource::Pdb,
    };
    let emitted = match chosen {
        Some(emitted) => emitted.clone(),
        None => emit::emit_with_pdb(files.dll, pdb, &truth, config.function_timeout),
    };
    let Emitted::C(c) = &emitted else {
        return failed(format!(
            "direct_call:local_emit:{}",
            emitted_reason(&emitted)
        ));
    };
    let variant_dir = config.out_dir.join(frozen.variant.to_string());
    let c_dir = variant_dir.join("c");
    fs::create_dir_all(&c_dir).map_err(io(&c_dir))?;
    let path = c_dir.join(format!("local_{rva:x}.c"));
    fs::write(&path, &c.source).map_err(io(&path))?;
    if chosen.is_none()
        && let Some((construct, _)) = translation_issue(
            compiler,
            &variant_dir.join("build"),
            &format!("pp_local_{rva:x}"),
            &c.source,
            macros,
        )?
    {
        return failed(format!(
            "direct_call:local_emit:c_invalid:{}",
            construct.as_str()
        ));
    }
    let contract = match contract::read(&c.source, base, size) {
        Ok(contract) => contract,
        Err(_) => return failed("direct_call:local_harness:hook:shape".to_owned()),
    };
    if contract.definition.name != format!("func_{rva:x}") {
        return failed("direct_call:local_name".to_owned());
    }
    if let Some(reason) = contract::harness_refusal(&contract, module_imports) {
        return failed(format!("direct_call:local_harness:{reason}"));
    }
    let unit = recompile::unit(&c.source);
    let mut objects = Vec::with_capacity(2);
    for level in Level::ALL {
        let dir = variant_dir.join("build").join(level.as_str());
        match compiler.compile(&dir, &format!("l_{rva:x}"), &unit, level) {
            Ok(object) => objects.push(object),
            Err(_) => return failed(format!("direct_call:local_build:{}", level.as_str())),
        }
    }
    let objects: [PathBuf; 2] = objects
        .try_into()
        .map_err(|_| ScoreError::Harness("two levels, two objects".to_owned()))?;
    Ok(LocalState::Ready(Box::new(Local {
        procedure,
        contract,
        c_sha256: sha256_hex(c.source.as_bytes()),
        objects,
    })))
}

/// The harness refusal of every batch row: its own (hook family, image
/// address values), then its direct calls, transitively: a callee that is
/// not an identity and has no ready local C (round 6, [`direct_issue`]),
/// not in the batch, refused itself, with a signature the forwarder cannot
/// bridge, or declared with another prototype by another caller.
fn harness_refusals(
    rows: &[Row<'_>],
    batch: &BTreeSet<usize>,
    locals: &BTreeMap<u64, LocalState>,
) -> BTreeMap<usize, String> {
    let mut refused: BTreeMap<usize, String> = batch
        .iter()
        .filter_map(|&index| rows[index].own.clone().map(|reason| (index, reason)))
        .collect();
    let mut prototypes: BTreeMap<&str, &contract::Prototype> = BTreeMap::new();
    for &index in batch {
        for hook in direct_hooks(rows[index].contract.as_ref()) {
            let first = *prototypes
                .entry(hook.prototype.name.as_str())
                .or_insert(&hook.prototype);
            if first != &hook.prototype && !refused.contains_key(&index) {
                refused.insert(index, "direct_call:hook_conflict".to_owned());
            }
        }
    }
    // A ready local that declares a hook with another prototype than its
    // first declaration conflicts (one definition per hook name).
    let mut conflicting = BTreeSet::new();
    for (rva, state) in locals {
        if let LocalState::Ready(local) = state {
            for hook in direct_hooks(Some(&local.contract)) {
                let first = *prototypes
                    .entry(hook.prototype.name.as_str())
                    .or_insert(&hook.prototype);
                if first != &hook.prototype {
                    conflicting.insert(*rva);
                }
            }
        }
    }
    loop {
        let mut changed = false;
        for &index in batch {
            if refused.contains_key(&index) {
                continue;
            }
            let reason = direct_hooks(rows[index].contract.as_ref()).find_map(|hook| {
                direct_issue(
                    rows,
                    batch,
                    &refused,
                    (locals, &conflicting),
                    hook,
                    &mut BTreeSet::new(),
                )
            });
            if let Some(reason) = reason {
                refused.insert(index, reason);
                changed = true;
            }
        }
        if !changed {
            return refused;
        }
    }
}

/// Why the direct call `hook` cannot forward, or `None`: to an identity row
/// (in the batch, not refused, a signature the forwarder bridges), or to a
/// ready local callee (round 6) whose own direct calls, transitively, can
/// all forward too. A target that is neither is `direct_call:not_identity`;
/// a local that failed gives its reason. `visiting` holds the locals on the
/// path, so a cycle among them ends.
fn direct_issue(
    rows: &[Row<'_>],
    batch: &BTreeSet<usize>,
    refused: &BTreeMap<usize, String>,
    (locals, conflicting): (&BTreeMap<u64, LocalState>, &BTreeSet<u64>),
    hook: &contract::Hook,
    visiting: &mut BTreeSet<u64>,
) -> Option<String> {
    match callee(rows, hook) {
        Some(target) if !batch.contains(&target) => {
            Some("direct_call:callee_unavailable".to_owned())
        }
        Some(target) if refused.contains_key(&target) => {
            Some("direct_call:callee_refused".to_owned())
        }
        Some(target) => rows[target].contract.as_ref().and_then(|callee| {
            runtime::forward_issue(&hook.prototype, &callee.definition).map(str::to_owned)
        }),
        None => {
            let local = match hook.target_rva.and_then(|rva| locals.get(&rva)) {
                None => return Some("direct_call:not_identity".to_owned()),
                Some(LocalState::Failed(reason)) => return Some(reason.clone()),
                Some(LocalState::Ready(local)) => local,
            };
            let rva = local.procedure.rva;
            if conflicting.contains(&rva) {
                return Some("direct_call:hook_conflict".to_owned());
            }
            if let Some(issue) = runtime::forward_issue(&hook.prototype, &local.contract.definition)
            {
                return Some(issue.to_owned());
            }
            if !visiting.insert(rva) {
                return None;
            }
            direct_hooks(Some(&local.contract)).find_map(|inner| {
                direct_issue(rows, batch, refused, (locals, conflicting), inner, visiting)
            })
        }
    }
}

/// The ready local callees the direct calls of `members` reach through
/// local callees only (an identity callee is its own row), by RVA.
fn local_closure(
    rows: &[Row<'_>],
    members: &[usize],
    locals: &BTreeMap<u64, LocalState>,
) -> BTreeSet<u64> {
    let mut closure = BTreeSet::new();
    let mut pending: Vec<&contract::Hook> = members
        .iter()
        .flat_map(|&index| direct_hooks(rows[index].contract.as_ref()))
        .collect();
    while let Some(hook) = pending.pop() {
        if callee(rows, hook).is_some() {
            continue;
        }
        if let Some(rva) = hook.target_rva
            && let Some(LocalState::Ready(local)) = locals.get(&rva)
            && closure.insert(rva)
        {
            pending.extend(direct_hooks(Some(&local.contract)));
        }
    }
    closure
}

fn direct_hooks(contract: Option<&Contract>) -> impl Iterator<Item = &contract::Hook> {
    contract
        .into_iter()
        .flat_map(|contract| &contract.hooks)
        .filter(|hook| hook.family == HookFamily::DirectCall)
}

/// The row of the identity at a direct-call hook's target RVA.
fn callee(rows: &[Row<'_>], hook: &contract::Hook) -> Option<usize> {
    let rva = hook.target_rva?;
    rows.iter().position(|row| row.function.rva == rva)
}

/// The per-level runs of one identity at one arena base list (`bases`):
/// the native run over the identity's cases, then the candidate DLL of each
/// level over the same selection, with the native run's base index and
/// restarts, each record written as `<name><tag>.<native|od|o2>.json`.
#[allow(clippy::too_many_arguments)]
fn execute_row(
    env: &ScoreEnv<'_>,
    config: &ScoreConfig,
    variant: &crate::manifest::VariantId,
    dll: &Path,
    size: u64,
    (name, case_filter): (&str, Option<Vec<(String, String)>>),
    dlls: &[Option<LinkedCandidate>; 2],
    (work, records, tag, bases): (&Path, &Path, &str, &[u64]),
    harness: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<[Option<LevelRun>; 2], ScoreError> {
    let name = name.to_owned();
    let both = |reason: String| {
        [
            Some(LevelRun::Unavailable {
                reason: reason.clone(),
            }),
            Some(LevelRun::Unavailable { reason }),
        ]
    };
    let selection = NativeSelection {
        exports: Some(vec![name.clone()]),
        cases: case_filter.clone(),
    };
    let (native, native_base) = match run_native_located(
        &config.oracle(&work.join(format!("native{tag}")), bases),
        env.corpus,
        env.record,
        variant,
        dll,
        &selection,
    ) {
        Ok(located) => located,
        Err(error) => return Ok(both(format!("native_runner:{}", error.code()))),
    };
    if !embedded_child(&native) {
        return Ok(both("harness:child".to_owned()));
    }
    note_harness(harness, &native);
    write_record(&records.join(format!("{name}{tag}.native.json")), &native)?;
    let mut runs = [None, None];
    for level in Level::ALL {
        let Some(linked) = &dlls[level.index()] else {
            runs[level.index()] = Some(LevelRun::Unavailable {
                reason: "no_candidate".to_owned(),
            });
            continue;
        };
        let candidate = Candidate {
            dll: linked.dll.clone(),
            sha256: linked.sha256.clone(),
            exports: Some(vec![name.clone()]),
            cases: case_filter.clone(),
            patch: Vec::new(),
            arena_index: native.arena.base_index,
            split_after: runner::native_splits(&native),
            imports: linked.dispatch.clone(),
            // The module copy never sits where the native module was,
            // so an image address compares only through its class
            // (module and RVA), never as a raw value.
            avoid_module_base: if config.avoid_native_module {
                native_base
            } else {
                None
            },
        };
        let run = match run_candidate_located(
            &config.oracle(&work.join(format!("{}{tag}", level.as_str())), bases),
            env.corpus,
            env.record,
            variant,
            dll,
            &candidate,
        ) {
            Ok((record, copy_base)) => {
                // The scorer's own check of the copy (round 5, review
                // L2), whatever the runner was told.
                if let Some(reason) = module_copy_issue(native_base, copy_base, size) {
                    runs[level.index()] = Some(LevelRun::Unavailable {
                        reason: reason.to_owned(),
                    });
                    continue;
                }
                if !embedded_child(&record) {
                    runs[level.index()] = Some(LevelRun::Unavailable {
                        reason: "harness:child".to_owned(),
                    });
                    continue;
                }
                note_harness(harness, &record);
                write_record(
                    &records.join(format!("{name}{tag}.{}.json", level.as_str())),
                    &record,
                )?;
                let outcomes =
                    compare_frozen(&native, &record, CompareMode::SameModule, env.record)
                        .into_iter()
                        .filter(|item| item.export == name)
                        .collect();
                LevelRun::Compared(outcomes)
            }
            Err(error) => LevelRun::Unavailable {
                reason: format!("candidate_runner:{}", error.code()),
            },
        };
        runs[level.index()] = Some(run);
    }
    Ok(runs)
}

/// A linked candidate DLL of one level: its path, SHA-256, and dispatch
/// table entries `(dll, symbol)` in slot order.
struct LinkedCandidate {
    dll: PathBuf,
    sha256: String,
    dispatch: Vec<(String, String)>,
}

/// A linked DLL and its dispatch table entries, or the failed link.
type LinkResult = Result<(PathBuf, Vec<(String, String)>), recompile::BuildFailure>;

/// The import hook definitions of a batch and its dispatch table: every
/// import hook name that [`imports::resolve`] accepts is a dispatcher with
/// the pinned prototype (a row whose declaration differs from it is refused
/// and never runs); any other is a stub, as is an unknown hook in the
/// harness's `aletheia_` namespace. The table holds each accepted
/// `(dll, symbol)` once, sorted.
fn import_definitions(
    contracts: &[&Contract],
    module_imports: &BTreeSet<(String, String)>,
) -> (BTreeMap<String, HookDefinition>, Vec<(String, String)>) {
    let mut resolved: BTreeMap<String, imports::Resolved> = BTreeMap::new();
    let mut stubs: BTreeMap<String, contract::Prototype> = BTreeMap::new();
    for contract in contracts {
        for hook in &contract.hooks {
            let name = &hook.prototype.name;
            match hook.family {
                HookFamily::Import => match imports::resolve(name, module_imports) {
                    Ok(item) => {
                        resolved.insert(name.clone(), item);
                    }
                    Err(_) => {
                        stubs
                            .entry(name.clone())
                            .or_insert_with(|| hook.prototype.clone());
                    }
                },
                HookFamily::Unknown if name.starts_with("aletheia_") => {
                    stubs
                        .entry(name.clone())
                        .or_insert_with(|| hook.prototype.clone());
                }
                _ => {}
            }
        }
    }
    let dispatch: Vec<(String, String)> = resolved
        .values()
        .map(|item| (item.dll.clone(), item.symbol.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut definitions = BTreeMap::new();
    for (name, item) in resolved {
        let index = dispatch
            .iter()
            .position(|(dll, symbol)| *dll == item.dll && *symbol == item.symbol)
            .expect("every resolved import is in the dispatch table");
        definitions.insert(
            name,
            HookDefinition::Import {
                hook: item.prototype,
                index,
            },
        );
    }
    for (name, hook) in stubs {
        definitions.insert(name, HookDefinition::Stub { hook });
    }
    (definitions, dispatch)
}

/// Generates and compiles the runtime for `members` and the ready local
/// callees they reach ([`local_closure`]; their direct calls forward into
/// `available` or those locals, else stubs; their import calls go through
/// the dispatch table, [`import_definitions`]; the image-address hook
/// checks against the frozen DLL's `(preferred base, size, executable
/// ranges)`) and links it with their objects. `Ok(Err)` is a failed link; a
/// runtime that does not compile is a harness error.
#[allow(clippy::too_many_arguments)]
fn link_batch(
    compiler: &Compiler,
    dir: &Path,
    stem: &str,
    rows: &[Row<'_>],
    members: &[usize],
    available: &BTreeSet<usize>,
    locals: &BTreeMap<u64, LocalState>,
    module_imports: &BTreeSet<(String, String)>,
    (base, size, executable): (u64, u64, &[(u64, u64)]),
    level: Level,
) -> Result<LinkResult, ScoreError> {
    let ready: Vec<&Local> = local_closure(rows, members, locals)
        .iter()
        .filter_map(|rva| match locals.get(rva) {
            Some(LocalState::Ready(local)) => Some(&**local),
            _ => None,
        })
        .collect();
    let mut functions = Vec::new();
    let mut contracts: Vec<&Contract> = Vec::new();
    for &index in members {
        let row = &rows[index];
        let Some(contract) = &row.contract else {
            continue;
        };
        functions.push(BatchFunction {
            identity: row.export.name.clone(),
            definition: contract.definition.clone(),
        });
        contracts.push(contract);
    }
    contracts.extend(ready.iter().map(|local| &local.contract));
    let local_definitions: Vec<contract::Prototype> = ready
        .iter()
        .map(|local| local.contract.definition.clone())
        .collect();
    let (mut hooks, dispatch) = import_definitions(&contracts, module_imports);
    for contract in &contracts {
        for hook in direct_hooks(Some(contract)) {
            if hooks.contains_key(&hook.prototype.name) {
                continue;
            }
            let target = match callee(rows, hook) {
                Some(target) => available
                    .contains(&target)
                    .then(|| rows[target].contract.as_ref())
                    .flatten()
                    .map(|callee| &callee.definition),
                None => ready
                    .iter()
                    .find(|local| Some(local.procedure.rva) == hook.target_rva)
                    .map(|local| &local.contract.definition),
            };
            let definition = match target {
                Some(callee) if runtime::forward_issue(&hook.prototype, callee).is_none() => {
                    HookDefinition::Forward {
                        hook: hook.prototype.clone(),
                        callee: callee.clone(),
                    }
                }
                _ => HookDefinition::Stub {
                    hook: hook.prototype.clone(),
                },
            };
            hooks.insert(hook.prototype.name.clone(), definition);
        }
    }
    use aletheia_core::decompile::c_runtime;

    let memory_shift = contracts
        .iter()
        .flat_map(|contract| &contract.hooks)
        .any(|hook| hook.family == HookFamily::MemoryShift);
    let vector_memory = contracts
        .iter()
        .flat_map(|contract| &contract.hooks)
        .any(|hook| hook.family == HookFamily::VectorMemory);
    let vector_float = contracts
        .iter()
        .flat_map(|contract| &contract.hooks)
        .any(|hook| hook.family == HookFamily::VectorFloat);
    let mut text = runtime::source(
        base,
        size,
        executable,
        &functions,
        &local_definitions,
        &hooks,
        &dispatch,
    );
    if memory_shift {
        text.push_str(c_runtime::MEMORY_SHIFT_HOOKS);
    }
    if vector_memory {
        text.push_str(c_runtime::VECTOR_MEMORY_HOOKS);
    }
    if vector_float {
        text.push_str(c_runtime::VECTOR_FLOAT_HOOKS);
    }
    let runtime_stem = format!("{stem}_runtime");
    let runtime_object = compiler
        .compile(dir, &runtime_stem, &text, level)
        .map_err(|failure| {
            ScoreError::Harness(format!(
                "the runtime did not compile at {}: {}\n{}",
                level.flag(),
                failure.codes,
                failure.log
            ))
        })?;
    let mut objects: Vec<PathBuf> = members
        .iter()
        .filter_map(|&index| rows[index].objects[level.index()].clone())
        .collect();
    objects.extend(
        ready
            .iter()
            .map(|local| local.objects[level.index()].clone()),
    );
    objects.push(runtime_object);
    if memory_shift {
        objects.push(
            compiler
                .assemble_runtime(dir, "memory_shift", c_runtime::MEMORY_SHIFT_X64)
                .map_err(|failure| {
                    ScoreError::Harness(format!(
                        "the Win64 memory-shift runtime did not assemble: {}\n{}",
                        failure.codes, failure.log
                    ))
                })?,
        );
    }
    if contracts.iter().any(|contract| {
        contract.hooks.iter().any(|hook| {
            matches!(
                hook.family,
                HookFamily::DivideError | HookFamily::UnsignedWideDivide
            )
        })
    }) {
        objects.push(
            compiler
                .assemble_runtime(dir, "divide_error", c_runtime::DIVIDE_ERROR_X64)
                .map_err(|failure| {
                    ScoreError::Harness(format!(
                        "the Win64 divide-error runtime did not assemble: {}\n{}",
                        failure.codes, failure.log
                    ))
                })?,
        );
    }
    if vector_memory {
        objects.push(
            compiler
                .assemble_runtime(dir, "vector_memory", c_runtime::VECTOR_MEMORY_X64)
                .map_err(|failure| {
                    ScoreError::Harness(format!(
                        "the Win64 vector runtime did not assemble: {}\n{}",
                        failure.codes, failure.log
                    ))
                })?,
        );
    }
    if vector_float {
        objects.push(
            compiler
                .assemble_runtime(dir, "vector_float", c_runtime::VECTOR_FLOAT_X64)
                .map_err(|failure| {
                    ScoreError::Harness(format!(
                        "the Win64 AVX runtime did not assemble: {}\n{}",
                        failure.codes, failure.log
                    ))
                })?,
        );
    }
    let dll = match compiler.link(dir, stem, &objects) {
        Ok(dll) => dll,
        Err(failure) => return Ok(Err(failure)),
    };
    // A candidate is the emitted C and the runtime only: no import table,
    // so nothing it calls can reach the C runtime (or the interposed
    // allocator) behind the harness's back.
    let bytes = fs::read(&dll).map_err(io(&dll))?;
    match candidate_imports(&bytes) {
        Ok(imports) if imports.is_empty() => Ok(Ok((dll, dispatch))),
        Ok(imports) => Ok(Err(recompile::BuildFailure {
            codes: format!("imports:{}", imports.join(",")),
            log: String::new(),
        })),
        Err(reason) => Ok(Err(recompile::BuildFailure {
            codes: "image".to_owned(),
            log: reason,
        })),
    }
}

/// The `module!symbol` imports of a candidate DLL.
pub fn candidate_imports(bytes: &[u8]) -> Result<Vec<String>, String> {
    let image = crate::build::pe::Image::parse(bytes).map_err(|error| error.to_string())?;
    let imports = image.imports().map_err(|error| error.to_string())?;
    let mut names = Vec::new();
    for module in &imports {
        if module.symbols.is_empty() {
            names.push(format!("{}!", module.dll));
        }
        for symbol in &module.symbols {
            names.push(match symbol {
                crate::build::pe::ImportedSymbol::Name(name) => format!("{}!{name}", module.dll),
                crate::build::pe::ImportedSymbol::Ordinal(ordinal) => {
                    format!("{}!#{ordinal}", module.dll)
                }
            });
        }
    }
    names.sort();
    Ok(names)
}

fn note_harness(harness: &mut BTreeMap<String, BTreeSet<String>>, record: &OracleRecord) {
    let mut add = |key: &str, value: String| {
        harness.entry(key.to_owned()).or_default().insert(value);
    };
    add("runner_version", record.harness.runner_version.to_string());
    add("protocol", record.harness.protocol.to_string());
    add("child_sha256", record.harness.child_sha256.clone());
    add("probe_sha256", record.harness.probe_sha256.clone());
    if let Some(python) = &record.harness.python {
        add("python", python.clone());
    }
    if let Some(vcruntime) = &record.vcruntime {
        add("vcruntime140_sha256", vcruntime.sha256.clone());
    }
}

fn write_record(path: &Path, record: &OracleRecord) -> Result<(), ScoreError> {
    fs::write(path, record.to_bytes()).map_err(io(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 7: a level validates only when it matched at both arena
    /// bases; a divergence at the second base names it; a run missing at
    /// one base, or holding other cases, is unavailable.
    #[test]
    fn both_arena_bases_must_match() {
        use crate::oracle::compare::{CaseOutcome, Field, Outcome};
        let case = |id: &str, outcome: Outcome| CaseOutcome {
            export: "f".to_owned(),
            case: id.to_owned(),
            outcome,
        };
        let diverge = |detail: &str| Outcome::Diverge {
            field: Field::Return,
            detail: detail.to_owned(),
        };
        let first = LevelRun::Compared(vec![
            case("a", Outcome::Validated),
            case("b", Outcome::Validated),
            case("c", diverge("first")),
        ]);
        let second = LevelRun::Compared(vec![
            case("a", Outcome::Validated),
            case("b", diverge("return value")),
            case("c", Outcome::Validated),
        ]);
        let base = runner::SECOND_ARENA_BASE;
        let Some(LevelRun::Compared(merged)) = merge_bases(Some(first.clone()), Some(second), base)
        else {
            panic!("compared");
        };
        assert_eq!(merged[0].outcome, Outcome::Validated);
        assert_eq!(
            merged[1].outcome,
            diverge("at the extra arena base 0x24129abc0000: return value")
        );
        assert_eq!(merged[2].outcome, diverge("first"));
        let same = merge_bases(Some(first.clone()), Some(first.clone()), base);
        assert_eq!(same, Some(first.clone()));
        assert_eq!(
            merge_bases(
                Some(first.clone()),
                Some(LevelRun::Unavailable {
                    reason: "native_runner:protocol".to_owned()
                }),
                base
            ),
            Some(LevelRun::Unavailable {
                reason: "extra_arena:native_runner:protocol".to_owned()
            })
        );
        assert_eq!(
            merge_bases(Some(first.clone()), None, base),
            Some(LevelRun::Unavailable {
                reason: "extra_arena:not_executed".to_owned()
            })
        );
        let fewer = LevelRun::Compared(vec![case("a", Outcome::Validated)]);
        assert_eq!(
            merge_bases(Some(first.clone()), Some(fewer), base),
            Some(LevelRun::Unavailable {
                reason: "extra_arena:cases".to_owned()
            })
        );
        let unavailable = LevelRun::Unavailable {
            reason: "no_candidate".to_owned(),
        };
        assert_eq!(
            merge_bases(Some(unavailable.clone()), Some(first), base),
            Some(unavailable)
        );
        // The second base is a usable base with the bits the first lacks.
        assert_eq!(
            runner::arena_bases_issue(&[runner::SECOND_ARENA_BASE]),
            None
        );
        assert_eq!(runner::arena_bases_issue(&runner::ARENA_BASES), None);
        // Round 8: the third base is usable, and with the second it differs
        // from every recorded first base in every bit from 23 to 46; the
        // second alone does not (bit 34, for one, it shares with 0x2000...).
        assert_eq!(runner::THIRD_ARENA_BASE, 0x0000_5bed_653c_0000);
        assert_eq!(runner::arena_bases_issue(&[runner::THIRD_ARENA_BASE]), None);
        for first in runner::ARENA_BASES {
            assert!(
                runner::extra_bases_cover(first, &runner::EXTRA_ARENA_BASES),
                "{first:#x}"
            );
            assert!(!runner::extra_bases_cover(
                first,
                &[runner::SECOND_ARENA_BASE]
            ));
        }
        assert_eq!(
            (runner::ARENA_BASES[0] ^ runner::SECOND_ARENA_BASE) & (1 << 34),
            0
        );
        assert!(runner::arena_bases_issue(&[]).is_some());
        assert!(runner::arena_bases_issue(&[0x2412_9abc_8000]).is_some());
        assert!(runner::arena_bases_issue(&[0x7fff_0000_0000]).is_some());
    }

    /// Round 6: local-callee discovery is bounded by hops from an identity
    /// and by count, expands each RVA once (a cycle ends), and marks what
    /// lies past a bound as limited without expanding it.
    #[test]
    fn local_discovery_is_bounded() {
        let mut expanded = Vec::new();
        let chain = discover(
            [1u64],
            |rva| {
                expanded.push(rva);
                (rva, vec![rva + 1])
            },
            || 0,
        );
        let hops = MAX_LOCAL_DEPTH as u64;
        assert_eq!(expanded, (1..=hops).collect::<Vec<_>>());
        assert_eq!(chain.len(), MAX_LOCAL_DEPTH + 1);
        assert_eq!(chain[&hops], hops);
        assert_eq!(chain[&(hops + 1)], 0, "past the hop bound: limited");
        let many = discover(100..140u64, |rva| (rva, Vec::new()), || 0);
        assert_eq!(
            many.values().filter(|value| **value != 0).count(),
            MAX_LOCALS
        );
        assert_eq!(many.len(), 40);
        let mut count = 0;
        let cycle = discover(
            [1u64, 2],
            |rva| {
                count += 1;
                (rva, vec![3 - rva, rva])
            },
            || 0,
        );
        assert_eq!((count, cycle.len()), (2, 2));
        assert!(discover(Vec::<u64>::new(), |rva| (rva, vec![rva]), || 0).is_empty());
    }

    /// Gap C: the planned cases are the frozen plan's, in plan order.
    #[test]
    fn planned_cases_come_from_the_frozen_plan() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let plan =
            InputPlan::load(root.join("test-corpus/plans/ord_musl_ctype/inputs.json")).unwrap();
        let export = plan
            .exports
            .iter()
            .find(|item| item.name == "isdigit")
            .unwrap();
        let ids: Vec<String> = export.cases.iter().map(|case| case.id.clone()).collect();
        assert!(!ids.is_empty());
        assert_eq!(planned_cases(&plan, "isdigit"), ids);
        assert!(planned_cases(&plan, "not_an_export").is_empty());
    }

    #[test]
    fn the_decompiler_identity_covers_the_core_sources() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        if !root.join(".git").exists() {
            return;
        }
        let pin = tree::pin(&root).unwrap();
        let first = decompiler_identity(&root, &pin).unwrap();
        assert_eq!(first.head.len(), 40);
        assert!(first.files > 100, "{first:?}");
        assert_eq!(first.source_sha256.len(), 64);
        assert_eq!(first.source, "rust/aletheia-core");
        assert_eq!(first.reproducible, scorecard::REPRODUCIBLE_IDENTITY);
        // Round 6: dirty is whether the pinned core is not HEAD's.
        let committed = String::from_utf8(
            source_set::git(&root, &["rev-parse", "HEAD:rust/aletheia-core"]).unwrap(),
        )
        .unwrap();
        assert_eq!(first.dirty, pin.paths[0].object != committed.trim());
        let mut moved = pin.clone();
        moved.paths[0].object = committed.trim().to_owned();
        assert!(!decompiler_identity(&root, &moved).unwrap().dirty);
        moved.paths[0].object = "0".repeat(40);
        assert!(decompiler_identity(&root, &moved).unwrap().dirty);
    }

    fn set(path: &str, files: u32, sha: char) -> source_set::SourceSet {
        source_set::SourceSet {
            path: path.to_owned(),
            files,
            sha256: sha.to_string().repeat(64),
        }
    }

    /// Follow-up (1) to (3): the build-time identity covers every set, and
    /// any difference from the run-time identity refuses the run.
    #[test]
    fn a_build_identity_mismatch_is_refused() {
        let built = vec![
            set("rust/aletheia-core", 600, 'a'),
            set("rust/aletheia-corpus", 90, 'b'),
            set("rust/Cargo.lock", 1, 'c'),
        ];
        assert!(check_build_identity(&built, &built).is_ok());
        let mut other = built.clone();
        other[0].sha256 = "d".repeat(64);
        let error = check_build_identity(&built, &other).unwrap_err();
        assert!(
            error.to_string().contains("rust/aletheia-core differs"),
            "{error}"
        );
        let mut other = built.clone();
        other[2].files = 2;
        assert!(check_build_identity(&built, &other).is_err());
        let mut other = built.clone();
        other[1].path = "rust/elsewhere".to_owned();
        assert!(check_build_identity(&built, &other).is_err());
        assert!(check_build_identity(&built, &built[..2]).is_err());
        assert!(check_build_identity(&built, &[]).is_err());
        // The embedded form round-trips; an unavailable or damaged one is
        // an error, never an empty identity.
        assert_eq!(
            source_set::decode(&source_set::encode(&built)).unwrap(),
            built
        );
        assert!(source_set::decode("unavailable:no git").is_err());
        assert!(source_set::decode("").is_err());
        assert!(source_set::decode("rust/aletheia-core\t1\tshort").is_err());
    }

    /// The identity this binary embeds names every source set, in order,
    /// and (in a checkout) the decompiler set is the one
    /// [`decompiler_identity`] reports.
    #[test]
    fn the_build_identity_names_every_source_set() {
        let built = source_set::decode(BUILD_IDENTITY).unwrap();
        let paths: Vec<&str> = built.iter().map(|item| item.path.as_str()).collect();
        assert_eq!(paths, source_set::SETS);
        assert!(built.iter().all(|item| item.files > 0));
        assert_eq!(built[5].files, 1, "Cargo.lock");
        assert_eq!(built[3].path, "rust/test-support/corpus.rs");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        if root.join(".git").exists() {
            let run = source_set::all(&root).unwrap();
            assert_eq!(
                run.iter().map(|item| &item.path).collect::<Vec<_>>(),
                built.iter().map(|item| &item.path).collect::<Vec<_>>()
            );
            let decompiler = decompiler_identity(&root, &tree::pin(&root).unwrap()).unwrap();
            assert_eq!(decompiler.source_sha256, run[0].sha256);
            assert_eq!(decompiler.files, run[0].files);
        }
    }
}
