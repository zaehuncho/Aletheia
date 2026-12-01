//! The Tier A known-source oracle runner (corpus WP6; suite plan T17
//! section 4.6; design section 4.2).
//!
//! [`run_native`] runs one frozen variant: it refuses anything but a
//! hash-verified corpus DLL built from the frozen recipes, checked against
//! `test-corpus/frozen/ordinary-v1.json` (accepted status, corpus manifest,
//! DLL, truth, plan, and selection SHA-256s, all written to the record's
//! `sources` with the freeze record's own SHA-256), and only a DLL whose
//! every import has a disposition ([`super::sites`]). The DLL, the FP probe, and (in candidate
//! mode) the candidate are opened without write or delete sharing and held
//! open until the child exits; the hash is taken from that handle. The
//! child is one `python -I` process per variant, in a job object
//! ([`super::job`]), fed one JSON spec on standard input, and it streams
//! one JSON line per case, so a crash or timeout locates the case in
//! flight. Every line is parsed into this module's types
//! (`deny_unknown_fields`) under a size limit.
//!
//! [`run_candidate`] runs a candidate DLL (recompiled C, or a negative
//! test's stand-in) in the same harness: same arena base index, plan,
//! callbacks, interposition, and baseline rules, with the frozen DLL
//! loaded once more as the module-data copy. A candidate may export
//! `aletheia_rt_image_base`, an 8-byte variable the child sets to the
//! copy's load address, through which it reaches module data. A candidate
//! with [`Candidate::imports`] exports the dispatch table
//! `aletheia_rt_imports` (one 8-byte slot per entry) and
//! `aletheia_rt_import_names` (`dll!symbol` per slot, NUL-separated); every
//! entry must be an import of the frozen DLL, and the child fills each slot,
//! before the first case, with what the module copy's interposed IAT slot
//! of that import holds, so the candidate's call reaches the same logging
//! thunk, bump allocator, or forwarded C runtime function (and records the
//! same events) as the native call. The record lists each slot as an
//! import of image `candidate_dispatch`. Once filled, the pages of
//! `aletheia_rt_image_base` and `aletheia_rt_imports` are made read-only
//! (the child refuses the run when that fails).
//!
//! A candidate with [`Candidate::avoid_module_base`] (the native run's
//! module load base, [`run_native_located`]) gets its module copy loaded
//! elsewhere: the child reserves that range before loading the copy, and
//! the runner refuses a copy that overlaps it, so a module address in the
//! two records can only agree through its pointer class (module and RVA),
//! never as a raw value. In both modes the child also reserves the image's
//! preferred range before loading the module, and the runner refuses any
//! child whose module overlaps it (`check_module_base`, protocol 5): no
//! module ever sits at its preferred base, so a raw preferred-base value
//! (`preferred_base + rva`, what C that bypasses the image-address hook
//! would store) is never a module address in any record. The older rule
//! that a candidate's copy lie exactly at its preferred range or wholly
//! apart from it ([`image_ranges_issue`], `image_ranges` unavailable) is
//! still checked.
//!
//! Neither function runs Aletheia's analysis or decompiler.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::build::lock::sha256_file;
use crate::build::msvc::{self, BuildOptions, MsvcToolchain, ToolchainId};
use crate::build::pe::{CHARACTERISTIC_DLL, Image, MACHINE_AMD64};
use crate::build::{hex, sha256_hex};
use crate::freeze::{ACCEPTED, CORPUS_NAME, FreezeRecord, FrozenVariant};
use crate::inputs::{ARENA_BYTES, GUARD_FILL, InputPlan};
use crate::manifest::{Corpus, Program, VariantId};
use crate::truth::Truth;

use super::job::{Job, JobLimits, LIMIT_FLAGS};
use super::prepare::{ImageSpec, PreparedCase, prepare_cases};
use super::probe::ProbeDll;
use super::record::{
    AllocatorRecord, ArenaRecord, Baseline, CandidateSource, CaseRecord, CaseResult, CaseStatus,
    DataState, Disposition, EventLog, ExportEntry, ExportStatus, Fault, FpCall, FpInitial,
    HarnessRecord, ImportRecord, JobReport, MemoryDiff, ModuleDiff, ModuleRecord, ORACLE_FORMAT,
    ORACLE_VERSION, OracleMode, OracleRecord, Patch, RecordSources, ReturnValue, RuntimeModule,
    Selection, Summary, VCRUNTIME,
};

/// Bumped when the runner or the child changes what is recorded. Version
/// 4: the candidate import dispatch table (`candidate_dispatch` imports).
/// Version 5: the module copy away from the native module, the image-range
/// check, and read-only runtime variables. Version 6: no module at its
/// preferred base (`check_module_base`), and the arena's module words
/// tagged in the memory digests (WP8 round 5, review M1). Version 7: the
/// arena base list is the run's ([`OracleConfig::arena_bases`]), so a run
/// can be made at the [`SECOND_ARENA_BASE`] too (WP8 round 7).
pub const RUNNER_VERSION: u32 = 7;
/// The child protocol version (the spec's `protocol`). Version 2: the
/// hello line reports the process's `VCRUNTIME140.dll` resolution. Version
/// 3: the candidate's `import_table` and the hello's `candidate_dispatch`.
/// Version 4: the module spec's `avoid` range, the hello's
/// `module_avoided`, and the read-only runtime pages. Version 5: the
/// preferred range reserved in both modes (the hello's
/// `preferred_avoided`), and the offsets of the arena's module words in
/// both memory digests.
pub const PROTOCOL: u32 = 5;
/// The child script, as checked in at `tools/corpus_oracle/oracle_child.py`.
pub const CHILD_SOURCE: &str = include_str!("../../../../tools/corpus_oracle/oracle_child.py");
/// The recorded arena base list (design section 4.2): the child takes the
/// first free one, and a candidate run must get the same index.
pub const ARENA_BASES: [u64; 4] = [
    0x0000_2000_0000_0000,
    0x0000_2800_0000_0000,
    0x0000_3000_0000_0000,
    0x0000_1800_0000_0000,
];
/// The second arena base of the scorer (WP8 round 7, review part (a)):
/// every one of [`ARENA_BASES`] has its low 43 bits zero, so a result that
/// depends on the low bits of an arena address would agree between native
/// and candidate by construction. This base, 64 KiB aligned, has bits 16 to
/// 42 non-zero and bit 31 set; the scorer runs native and candidate at it
/// too and requires a match at both bases.
pub const SECOND_ARENA_BASE: u64 = 0x0000_2412_9abc_0000;

/// The bits of an arena address that the arena base alone decides: every
/// arena address is the base plus an offset below the reserve (5 MiB, under
/// 2^23), and user space ends at 2^47, so bits 23 to 46.
pub const ARENA_BASE_BITS: u64 = 0x0000_7fff_ff80_0000;

/// The third arena base of the scorer (WP8 round 8, review Low 2): the
/// second's complement within [`ARENA_BASE_BITS`] (so still 64 KiB aligned
/// and in user space). The second base alone differs from the first only in
/// the bits of `first ^ second`; with the third, for any first base and any
/// bit from 23 to 46, one of the two differs from it there
/// ([`extra_bases_cover`]).
pub const THIRD_ARENA_BASE: u64 = SECOND_ARENA_BASE ^ ARENA_BASE_BITS;

/// The arena bases the scorer runs every row at besides the recorded list.
pub const EXTRA_ARENA_BASES: [u64; 2] = [SECOND_ARENA_BASE, THIRD_ARENA_BASE];

/// Whether, for the arena base `first`, some base of `extra` differs from
/// it in every bit of [`ARENA_BASE_BITS`].
pub fn extra_bases_cover(first: u64, extra: &[u64]) -> bool {
    extra
        .iter()
        .fold(0u64, |covered, base| covered | (first ^ base))
        & ARENA_BASE_BITS
        == ARENA_BASE_BITS
}

/// Why `bases` cannot be a run's arena base list, if it cannot: empty, or
/// a base that is zero, not 64 KiB aligned, or whose reserve does not end
/// below `0x7ff0_0000_0000`.
pub fn arena_bases_issue(bases: &[u64]) -> Option<String> {
    if bases.is_empty() {
        return Some("no arena base".to_owned());
    }
    bases.iter().find_map(|&base| {
        let fits = base
            .checked_add(ARENA_LAYOUT.reserve)
            .is_some_and(|end| end <= 0x7ff0_0000_0000);
        (base == 0 || base % 0x1_0000 != 0 || !fits)
            .then(|| format!("arena base {base:#x} is not a usable 64 KiB aligned user address"))
    })
}

/// Name of the optional candidate variable the child sets to the copy's
/// load address.
pub const IMAGE_BASE_VARIABLE: &str = "aletheia_rt_image_base";
/// Name of the candidate's import dispatch table (8 bytes per slot).
pub const IMPORT_SLOTS: &str = "aletheia_rt_imports";
/// Name of the candidate's dispatch names (`dll!symbol` per slot, each
/// followed by a NUL, then an empty name).
pub const IMPORT_NAMES: &str = "aletheia_rt_import_names";
/// The runtime's own exports, which are not identities.
const RUNTIME_EXPORTS: [&str; 3] = [IMAGE_BASE_VARIABLE, IMPORT_SLOTS, IMPORT_NAMES];
/// Most dispatch table entries of one candidate.
const MAX_DISPATCH: usize = 256;
/// Largest fixture, candidate, or runtime DLL hashed, in bytes.
const MAX_DLL_BYTES: u64 = 64 * 1024 * 1024;
/// Largest single line the child may print, in bytes.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Largest total output of one child, in bytes.
const MAX_OUTPUT_BYTES: usize = 512 * 1024 * 1024;
/// Largest standard-error text kept for the run log, in bytes.
const MAX_STDERR_BYTES: usize = 64 * 1024;
/// `FILE_SHARE_READ`: other opens may read, nobody may write or delete.
const FILE_SHARE_READ: u32 = 0x1;
/// `CREATE_NO_WINDOW`.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Most child processes one record may use (one per lost case, plus one).
const MAX_SEGMENTS: usize = 64;

/// The arena layout (offsets from the base).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaLayout {
    pub reserve: u64,
    pub plan_bytes: u64,
    pub scratch_offset: u64,
    pub scratch_bytes: u64,
    pub heap_offset: u64,
    pub heap_bytes: u64,
}

/// The v1 layout: the 1 MiB plan arena of `aletheia.inputs`, 64 KiB of
/// scratch for by-value record copies and hidden return buffers, the heap
/// up to 4 MiB, then 1 MiB reserved without access, so a read past the
/// heap faults.
pub const ARENA_LAYOUT: ArenaLayout = ArenaLayout {
    reserve: 0x50_0000,
    plan_bytes: ARENA_BYTES,
    scratch_offset: ARENA_BYTES,
    scratch_bytes: 0x1_0000,
    heap_offset: ARENA_BYTES + 0x1_0000,
    heap_bytes: 0x40_0000 - (ARENA_BYTES + 0x1_0000),
};

/// Bump-allocator alignment and fills (Codex decision D2).
pub const HEAP_ALIGNMENT: u64 = 16;
pub const MALLOC_FILL: u8 = 0xcd;
pub const FREE_FILL: u8 = 0xdd;

/// The allocator's lifecycle rules, exactly as the child implements them.
pub const ALLOCATOR_RULES: [&str; 7] = [
    "malloc(n) returns a new block of max(n, 1) bytes at the next 16-byte-aligned address of the heap region, filled with 0xcd; it returns null when the block does not fit (allocation failure); no block is ever reused",
    "calloc(n, size) is a block of n * size bytes (at least 1) filled with 0x00; it returns null when n * size overflows 64 bits or does not fit",
    "realloc(null, n) is malloc(n); realloc(p, 0) frees p and returns null (UCRT behaviour); otherwise it always moves: a new block filled with 0xcd, the first min(old size, n) bytes copied from p, then p freed; on failure it returns null and p stays allocated",
    "free(null) does nothing; free(p) fills p's block with 0xdd and marks it freed",
    "free(p) or realloc(p, n) of a pointer that is not the start of a live block changes nothing, is logged with state invalid or freed, and makes the case oracle_unavailable{heap_lifecycle} natively",
    "blocks are numbered from 0 in allocation order across the whole child run (heap#n); the heap persists across cases and exports in plan order, the plan region is rewritten before every case",
    "zalloc(opaque, items, size) is malloc(items * size) and zfree(opaque, p) is free(p), logged as callback events",
];

/// How the harness is run.
#[derive(Debug, Clone)]
pub struct OracleConfig {
    /// A 64-bit CPython 3.8 or newer (`ctypes`, audit hooks).
    pub python: PathBuf,
    /// Where the child script is written and the run log kept.
    pub work_dir: PathBuf,
    pub probe: ProbeDll,
    pub limits: JobLimits,
    /// Wall-clock limit of one child.
    pub wall: Duration,
    /// Longest wait for the next line of the child; a case that runs longer
    /// is killed and recorded as `timeout`, and a fresh child continues.
    pub case_timeout: Duration,
    /// The arena base list the child takes the first free base from, and
    /// the record names ([`ARENA_BASES`], or `[SECOND_ARENA_BASE]` for the
    /// scorer's second run).
    pub arena_bases: Vec<u64>,
}

/// The default job limits: T17 section 4.6 (kill on close, one process,
/// 256 MiB), except the per-process user time, raised from 10 s to 120 s
/// because one child runs a whole variant (cases in plan order so module
/// state evolves as in the recompiled child), up to 3,954 cases.
pub const DEFAULT_LIMITS: JobLimits = JobLimits {
    process_memory: 256 * 1024 * 1024,
    active_processes: 1,
    user_time_100ns: 120 * 10_000_000,
};
/// The default wall-clock limit of one child.
pub const DEFAULT_WALL: Duration = Duration::from_secs(300);
/// The default per-case limit.
pub const DEFAULT_CASE_TIMEOUT: Duration = Duration::from_secs(20);

/// Why the runner refused or failed. Each class has its own
/// [`OracleError::code`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OracleError {
    #[error("the freeze record is not accepted (status {0:?})")]
    NotAccepted(String),
    #[error("the corpus manifest {found} differs from the frozen {frozen}")]
    ManifestMismatch { frozen: String, found: String },
    #[error("variant {0} is not in the freeze record or the corpus")]
    UnknownVariant(String),
    #[error("{what} {path}: SHA-256 {found} differs from the frozen {frozen}")]
    HashMismatch {
        what: &'static str,
        path: String,
        frozen: String,
        found: String,
    },
    #[error("import {dll}!{symbol} has no oracle disposition (default refusal)")]
    ImportNotAllowed { dll: String, symbol: String },
    #[error("image refused: {reason}")]
    Image { reason: String },
    #[error("truth refused: {reason}")]
    Truth { reason: String },
    #[error("plan refused: {reason}")]
    Plan { reason: String },
    #[error("candidate refused: {reason}")]
    Candidate { reason: String },
    #[error("FP probe: {0}")]
    Probe(String),
    #[error("job object: {0}")]
    Job(String),
    #[error("child protocol: {0}")]
    Protocol(String),
    #[error("build: {0}")]
    Build(String),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl OracleError {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAccepted(_) => "not_accepted",
            Self::ManifestMismatch { .. } => "manifest_mismatch",
            Self::UnknownVariant(_) => "unknown_variant",
            Self::HashMismatch { .. } => "hash_mismatch",
            Self::ImportNotAllowed { .. } => "import_not_allowed",
            Self::Image { .. } => "image",
            Self::Truth { .. } => "truth",
            Self::Plan { .. } => "plan",
            Self::Candidate { .. } => "candidate",
            Self::Probe(_) => "probe",
            Self::Job(_) => "job",
            Self::Protocol(_) => "protocol",
            Self::Build(_) => "build",
            Self::Io { .. } => "io",
        }
    }
}

/// A DLL opened without write or delete sharing, with the SHA-256 of the
/// bytes read through that handle. Holding it keeps the file unchanged.
#[derive(Debug)]
pub struct LockedFile {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub sha256: String,
    _handle: File,
}

impl LockedFile {
    /// Opens `path` share-read-only and reads at most [`MAX_DLL_BYTES`].
    pub fn open(path: &Path) -> Result<Self, OracleError> {
        let io_error = |source| OracleError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(FILE_SHARE_READ);
        }
        let file = options.open(path).map_err(io_error)?;
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_DLL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.len() as u64 > MAX_DLL_BYTES {
            return Err(OracleError::Image {
                reason: format!("{} is larger than {MAX_DLL_BYTES} bytes", path.display()),
            });
        }
        Ok(Self {
            path: msvc::plain_path(&fs::canonicalize(path).map_err(io_error)?),
            sha256: sha256_hex(&bytes),
            bytes,
            _handle: file,
        })
    }
}

/// The frozen inputs of one variant, all checked against the freeze record.
struct Frozen<'a> {
    program: &'a Program,
    frozen: &'a FrozenVariant,
    record: &'a FreezeRecord,
    plan: InputPlan,
    truth: Truth,
}

fn frozen_inputs<'a>(
    corpus: &'a Corpus,
    record: &'a FreezeRecord,
    variant: &VariantId,
) -> Result<Frozen<'a>, OracleError> {
    if record.status != ACCEPTED {
        return Err(OracleError::NotAccepted(record.status.clone()));
    }
    if record.manifest_sha256 != corpus.manifest_sha256() {
        return Err(OracleError::ManifestMismatch {
            frozen: record.manifest_sha256.clone(),
            found: corpus.manifest_sha256().to_owned(),
        });
    }
    let frozen = record
        .variants
        .iter()
        .find(|frozen| frozen.variant == *variant)
        .ok_or_else(|| OracleError::UnknownVariant(variant.to_string()))?;
    let program = corpus
        .program(variant.program())
        .ok_or_else(|| OracleError::UnknownVariant(variant.to_string()))?;
    let frozen_program = record
        .programs
        .iter()
        .find(|item| item.id == program.id)
        .ok_or_else(|| OracleError::UnknownVariant(variant.to_string()))?;
    let root = corpus.root();
    let check =
        |what: &'static str, relative: &str, expected: &str| -> Result<PathBuf, OracleError> {
            let path = root.join(relative);
            let (_, found) =
                sha256_file(&path, MAX_DLL_BYTES).map_err(|error| OracleError::Io {
                    path: path.clone(),
                    source: io::Error::other(error.to_string()),
                })?;
            if found != expected {
                return Err(OracleError::HashMismatch {
                    what,
                    path: relative.to_owned(),
                    frozen: expected.to_owned(),
                    found,
                });
            }
            Ok(path)
        };
    let plan_path = check(
        "plan",
        &frozen_program.inputs.path,
        &frozen_program.inputs.sha256,
    )?;
    if frozen.inputs_sha256 != frozen_program.inputs.sha256 {
        return Err(OracleError::Plan {
            reason: "the variant's plan hash differs from its program's".to_owned(),
        });
    }
    if frozen.selection_sha256.as_deref()
        != frozen_program
            .selection
            .as_ref()
            .map(|selection| selection.sha256.as_str())
    {
        return Err(OracleError::Plan {
            reason: "the variant's selection hash differs from its program's".to_owned(),
        });
    }
    if let Some(selection) = &frozen_program.selection {
        check("selection", &selection.path, &selection.sha256)?;
    }
    let truth_path = check("truth", &frozen.truth.path, &frozen.truth.sha256)?;
    let plan = InputPlan::load(&plan_path).map_err(|error| OracleError::Plan {
        reason: error.to_string(),
    })?;
    plan.check_against(program, &plan_path)
        .map_err(|error| OracleError::Plan {
            reason: error.to_string(),
        })?;
    let truth = Truth::load(&truth_path).map_err(|error| OracleError::Truth {
        reason: error.to_string(),
    })?;
    if truth.variant != *variant {
        return Err(OracleError::Truth {
            reason: format!("the truth is for {}", truth.variant),
        });
    }
    Ok(Frozen {
        program,
        frozen,
        record,
        plan,
        truth,
    })
}

/// Checks a DLL image: PE32+ x64 DLL without TLS; returns its exports and
/// imports.
fn check_image(
    bytes: &[u8],
) -> Result<
    (
        Vec<crate::build::pe::ExportedSymbol>,
        Vec<crate::build::pe::ImportedModule>,
    ),
    OracleError,
> {
    let refuse = |reason: String| OracleError::Image { reason };
    let image = Image::parse(bytes).map_err(|error| refuse(error.to_string()))?;
    if image.machine() != MACHINE_AMD64 || image.characteristics() & CHARACTERISTIC_DLL == 0 {
        return Err(refuse("not an x64 DLL".to_owned()));
    }
    if image.has_tls() {
        return Err(refuse("has a TLS directory".to_owned()));
    }
    let exports = image.exports().map_err(|error| refuse(error.to_string()))?;
    let imports = image.imports().map_err(|error| refuse(error.to_string()))?;
    Ok((exports, imports))
}

/// A candidate DLL for [`run_candidate`].
#[derive(Debug, Clone, Default)]
pub struct Candidate {
    pub dll: PathBuf,
    /// The SHA-256 the caller recorded when it built the candidate; the
    /// runner refuses a file with any other hash.
    pub sha256: String,
    /// Identities to run (`None`: every identity the candidate exports).
    pub exports: Option<Vec<String>>,
    /// `(export, case)` pairs to run (`None`: every case of those exports).
    pub cases: Option<Vec<(String, String)>>,
    /// Bytes written into the module copy before its baseline (negative
    /// tests only).
    pub patch: Vec<Patch>,
    /// The arena base index the native record got (must match).
    pub arena_index: Option<u32>,
    /// The cases the native record lost (`timeout`, `child_exit`): skipped,
    /// each followed by a fresh child, as in the native run
    /// ([`native_splits`]).
    pub split_after: Vec<(String, String)>,
    /// The import dispatch table, `(dll, symbol)` per slot in slot order:
    /// each must be an import of the frozen DLL, spelled as its import
    /// table spells it. Empty for a candidate without the table.
    pub imports: Vec<(String, String)>,
    /// The load base the native run's module had: the child keeps the
    /// module copy out of `[base, base + SizeOfImage)`.
    pub avoid_module_base: Option<u64>,
}

/// Why a candidate's module copy loaded at `loaded` cannot be used with
/// absolute preferred-base addresses, if it cannot: the copy must be at
/// its preferred base or disjoint from `[preferred, preferred + size)`.
pub fn image_ranges_issue(loaded: u64, preferred: u64, size: u64) -> Option<&'static str> {
    let disjoint = loaded.checked_add(size).is_some_and(|end| end <= preferred)
        || preferred.checked_add(size).is_some_and(|end| end <= loaded);
    if loaded == preferred || disjoint {
        None
    } else {
        Some("image_ranges")
    }
}

/// Whether `[a, a + size)` and `[b, b + size)` are disjoint.
fn disjoint(a: u64, b: u64, size: u64) -> bool {
    a.checked_add(size).is_some_and(|end| end <= b)
        || b.checked_add(size).is_some_and(|end| end <= a)
}

/// The cases of `native` after which its run started a fresh child, for
/// [`Candidate::split_after`].
pub fn native_splits(native: &OracleRecord) -> Vec<(String, String)> {
    native
        .restarts
        .iter()
        .filter_map(|key| key.split_once('/'))
        .map(|(export, case)| (export.to_owned(), case.to_owned()))
        .collect()
}

/// The identities and cases a native run is limited to
/// ([`run_native_selected`]).
#[derive(Debug, Clone, Default)]
pub struct NativeSelection {
    /// Identities to run (`None`: every identity).
    pub exports: Option<Vec<String>>,
    /// `(export, case)` pairs to run (`None`: every case of those exports).
    pub cases: Option<Vec<(String, String)>>,
}

impl NativeSelection {
    /// The selection a candidate record ran (its identities and case
    /// filter), so the native run goes through the same case sequence.
    pub fn of_candidate(candidate: &OracleRecord) -> Option<Self> {
        let source = candidate.candidate.as_ref()?;
        Some(Self {
            exports: Some(source.exports.clone()),
            cases: source.cases.as_ref().map(|cases| {
                cases
                    .iter()
                    .filter_map(|key| key.split_once('/'))
                    .map(|(export, case)| (export.to_owned(), case.to_owned()))
                    .collect()
            }),
        })
    }
}

/// Runs the frozen DLL of `variant` natively and returns its record.
pub fn run_native(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
) -> Result<OracleRecord, OracleError> {
    run(
        config,
        corpus,
        record,
        variant,
        dll,
        None,
        None,
        CHILD_SOURCE,
    )
    .map(|(record, _)| record)
}

/// Runs the frozen DLL of `variant` natively over `selection` only, in plan
/// order, and returns its record (with [`OracleRecord::selection`] set).
/// This is the native side for a candidate that provides only some
/// identities: module and heap state then evolve through the same case
/// sequence on both sides (frozen README section 3(b)), which a comparison
/// with the whole-plan record cannot give ([`super::compare::compare_frozen`]
/// marks the cases such drift may reach `partial_state`).
pub fn run_native_selected(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
    selection: &NativeSelection,
) -> Result<OracleRecord, OracleError> {
    run_native_located(config, corpus, record, variant, dll, selection).map(|(record, _)| record)
}

/// [`run_native_selected`], also returning the load base the first child
/// gave the module (never part of the record, which holds no load base;
/// the scorer passes it on as [`Candidate::avoid_module_base`]).
pub fn run_native_located(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
    selection: &NativeSelection,
) -> Result<(OracleRecord, Option<u64>), OracleError> {
    run(
        config,
        corpus,
        record,
        variant,
        dll,
        None,
        Some(selection),
        CHILD_SOURCE,
    )
}

/// Runs `candidate` in place of the frozen DLL of `variant` (which is
/// loaded as the module-data copy) and returns its record.
pub fn run_candidate(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
    candidate: &Candidate,
) -> Result<OracleRecord, OracleError> {
    run_candidate_located(config, corpus, record, variant, dll, candidate).map(|(record, _)| record)
}

/// [`run_candidate`], also returning the load base the first child gave
/// the module copy (never part of the record), so the scorer can check it
/// against the native run's.
pub fn run_candidate_located(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
    candidate: &Candidate,
) -> Result<(OracleRecord, Option<u64>), OracleError> {
    run(
        config,
        corpus,
        record,
        variant,
        dll,
        Some(candidate),
        None,
        CHILD_SOURCE,
    )
}

/// [`run_candidate_located`] with `child` in place of [`CHILD_SOURCE`]: for
/// the runner's own negative tests only (a child that does not keep the
/// module copy away from the native module must be refused by the runner's
/// checks). The record's `harness.child_sha256` names the script that ran,
/// and the scorer refuses any record whose child is not [`CHILD_SOURCE`].
pub fn run_candidate_with_child(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
    candidate: &Candidate,
    child: &str,
) -> Result<(OracleRecord, Option<u64>), OracleError> {
    run(
        config,
        corpus,
        record,
        variant,
        dll,
        Some(candidate),
        None,
        child,
    )
}

/// Verifies a would-be fixture without running anything: the freeze
/// record, the plan, the truth, the DLL hash, and the import dispositions.
/// [`run_native`] does exactly these checks first.
pub fn verify_native(
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
) -> Result<(), OracleError> {
    let frozen = frozen_inputs(corpus, record, variant)?;
    let module = LockedFile::open(dll)?;
    check_frozen_dll(&frozen, &module)?;
    let (exports, imports) = check_image(&module.bytes)?;
    ImageSpec::new(&module.bytes, &exports, &imports, Some(&frozen.truth))?;
    Ok(())
}

/// Checks a DLL image as the runner does before it hands the DLL to the
/// child: a PE32+ x64 DLL without TLS whose every import is by name, on the
/// C runtime allowlist, and has a disposition (default refusal). Returns
/// the imports with their dispositions.
pub fn check_dll_image(bytes: &[u8]) -> Result<Vec<(String, String, Disposition)>, OracleError> {
    let (exports, imports) = check_image(bytes)?;
    Ok(ImageSpec::new(bytes, &exports, &imports, None)?.imports)
}

/// Runs `script` with `python -I` in a job object with `config.limits`
/// (the same launch as the oracle child, without a spec) and returns its
/// exit code and standard output. For tests of the job limits.
pub fn run_script_in_job(
    config: &OracleConfig,
    script: &str,
) -> Result<(Option<i32>, String), OracleError> {
    fs::create_dir_all(&config.work_dir).map_err(|source| OracleError::Io {
        path: config.work_dir.clone(),
        source,
    })?;
    let path = config.work_dir.join("job_probe.py");
    fs::write(&path, script).map_err(|source| OracleError::Io {
        path: path.clone(),
        source,
    })?;
    let job = Job::new(&config.limits).map_err(|error| OracleError::Job(error.to_string()))?;
    let mut child = child_command(config, &config.work_dir, &path)
        .spawn()
        .map_err(|source| OracleError::Io {
            path: config.python.clone(),
            source,
        })?;
    if let Err(error) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(OracleError::Job(error.to_string()));
    }
    // The script waits for one line on standard input, so it does nothing
    // before it is in the job.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"go\n");
    }
    let mut stdout = String::new();
    if let Some(stream) = child.stdout.take() {
        let _ = stream
            .take(MAX_STDERR_BYTES as u64)
            .read_to_string(&mut stdout);
    }
    let deadline = Instant::now() + config.wall;
    let status = wait_with_deadline(&mut child, deadline);
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(job);
    Ok((status.and_then(|status| status.code()), stdout))
}

/// Runs the oracle child itself ([`CHILD_SOURCE`], in the oracle job object,
/// launched as for a variant) in its sandbox self-test mode: once it is in
/// the job and has installed its audit hook, it seals the hook as an
/// oracle run does and attempts each operation the hook must refuse (a TCP
/// connection to `127.0.0.1:port`, a new socket, a subprocess,
/// `os.system`, a spawn, `os.startfile`, a new library load, network
/// imports, and creating `marker` for writing two ways). Returns what each
/// attempt raised, by name (`allowed` when it went through). For the test
/// that the child's network, process, and file-write refusals hold.
pub fn run_child_sandbox_probe(
    config: &OracleConfig,
    port: u16,
    marker: &Path,
) -> Result<BTreeMap<String, String>, OracleError> {
    fs::create_dir_all(&config.work_dir).map_err(|source| OracleError::Io {
        path: config.work_dir.clone(),
        source,
    })?;
    let script = config.work_dir.join("oracle_child.py");
    fs::write(&script, CHILD_SOURCE).map_err(|source| OracleError::Io {
        path: script.clone(),
        source,
    })?;
    let mut spec_line = serde_json::to_vec(&json!({
        "protocol": PROTOCOL,
        "sandbox_probe": {"port": port, "marker": marker.display().to_string()},
    }))
    .map_err(|error| OracleError::Protocol(error.to_string()))?;
    spec_line.push(b'\n');
    let job = Job::new(&config.limits).map_err(|error| OracleError::Job(error.to_string()))?;
    let mut child = child_command(config, &config.work_dir, &script)
        .spawn()
        .map_err(|source| OracleError::Io {
            path: config.python.clone(),
            source,
        })?;
    if let Err(error) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(OracleError::Job(error.to_string()));
    }
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&spec_line);
    }
    let mut stdout = String::new();
    if let Some(stream) = child.stdout.take() {
        let _ = stream
            .take(MAX_STDERR_BYTES as u64)
            .read_to_string(&mut stdout);
    }
    let status = wait_with_deadline(&mut child, Instant::now() + config.wall);
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(job);
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SandboxLine {
        #[allow(dead_code)]
        t: String,
        results: BTreeMap<String, String>,
    }
    for line in stdout.lines() {
        let Ok(tag) = serde_json::from_str::<Tag>(line) else {
            continue;
        };
        match tag.t.as_str() {
            "sandbox" => {
                let parsed: SandboxLine = serde_json::from_str(line)
                    .map_err(|error| OracleError::Protocol(format!("sandbox line: {error}")))?;
                return Ok(parsed.results);
            }
            "refused" => {
                return Err(OracleError::Protocol(format!("the child refused: {line}")));
            }
            _ => {}
        }
    }
    Err(OracleError::Protocol(format!(
        "no sandbox report (exit {:?}): {stdout}",
        status.and_then(|status| status.code())
    )))
}

fn child_command(config: &OracleConfig, work_dir: &Path, script: &Path) -> Command {
    let mut command = Command::new(&config.python);
    command
        .arg("-I")
        .arg(script)
        .current_dir(work_dir)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

fn check_frozen_dll(frozen: &Frozen<'_>, module: &LockedFile) -> Result<(), OracleError> {
    if module.sha256 != frozen.frozen.dll_sha256 {
        return Err(OracleError::HashMismatch {
            what: "DLL",
            path: module.path.display().to_string(),
            frozen: frozen.frozen.dll_sha256.clone(),
            found: module.sha256.clone(),
        });
    }
    Ok(())
}

/// Checks a candidate's dispatch entries before the child runs: none, and
/// then no dispatch exports, or at most [`MAX_DISPATCH`] distinct imports
/// of the frozen DLL with both dispatch exports present.
fn check_dispatch(
    imports: &[(String, String)],
    candidate: &ImageSpec,
    module: &ImageSpec,
) -> Result<(), OracleError> {
    let refuse = |reason: String| Err(OracleError::Candidate { reason });
    let exported = [IMPORT_SLOTS, IMPORT_NAMES].map(|name| candidate.exports.contains_key(name));
    if imports.is_empty() {
        if exported.iter().any(|present| *present) {
            return refuse("the candidate exports a dispatch table without entries".to_owned());
        }
        return Ok(());
    }
    if exported.iter().any(|present| !*present) {
        return refuse(format!(
            "the candidate does not export {IMPORT_SLOTS} and {IMPORT_NAMES}"
        ));
    }
    if imports.len() > MAX_DISPATCH {
        return refuse(format!("{} dispatch entries", imports.len()));
    }
    let unique: BTreeSet<&(String, String)> = imports.iter().collect();
    if unique.len() != imports.len() {
        return refuse("a dispatch entry is listed twice".to_owned());
    }
    for (dll, symbol) in imports {
        if !module
            .imports
            .iter()
            .any(|(module_dll, module_symbol, _)| module_dll == dll && module_symbol == symbol)
        {
            return refuse(format!(
                "dispatch entry {dll}!{symbol} is not an import of the frozen DLL"
            ));
        }
    }
    Ok(())
}

/// Checks the child's report of the dispatch table: exactly the requested
/// entries in slot order, each with the frozen DLL's disposition and the
/// module copy's resolution of that import.
fn check_dispatch_report(
    imports: &[(String, String)],
    hello: &HelloLine,
    module: &ImageSpec,
) -> Result<(), OracleError> {
    let Some(module_lines) = &hello.imports else {
        // The child stopped before it loaded the module (no arena).
        return Ok(());
    };
    let reported = hello.candidate_dispatch.as_deref().unwrap_or_default();
    let refuse = |why: String| Err(OracleError::Protocol(format!("candidate dispatch: {why}")));
    if reported.len() != imports.len() {
        return refuse(format!(
            "{} slots reported, {} requested",
            reported.len(),
            imports.len()
        ));
    }
    for (line, (dll, symbol)) in reported.iter().zip(imports) {
        if line.dll != *dll || line.symbol != *symbol {
            return refuse(format!(
                "slot {}!{} reported for {dll}!{symbol}",
                line.dll, line.symbol
            ));
        }
        let disposition = module
            .imports
            .iter()
            .find(|(module_dll, module_symbol, _)| module_dll == dll && module_symbol == symbol)
            .map(|item| item.2);
        let resolved = module_lines
            .iter()
            .find(|item| item.dll == *dll && item.symbol == *symbol)
            .map(|item| item.resolved.path.to_lowercase());
        if disposition != Some(line.disposition)
            || resolved != Some(line.resolved.path.to_lowercase())
        {
            return refuse(format!(
                "{dll}!{symbol} is not the module's interposed import"
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run(
    config: &OracleConfig,
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    dll: &Path,
    candidate: Option<&Candidate>,
    native_selection: Option<&NativeSelection>,
    child: &str,
) -> Result<(OracleRecord, Option<u64>), OracleError> {
    if let Some(issue) = arena_bases_issue(&config.arena_bases) {
        return Err(OracleError::Protocol(issue));
    }
    let frozen = frozen_inputs(corpus, record, variant)?;
    let module = LockedFile::open(dll)?;
    check_frozen_dll(&frozen, &module)?;
    let (module_exports, module_imports) = check_image(&module.bytes)?;
    let module_spec = ImageSpec::new(
        &module.bytes,
        &module_exports,
        &module_imports,
        Some(&frozen.truth),
    )?;
    let (expected_objects, expected_gaps) = module_spec.expected_baseline(&module.bytes)?;
    let probe = LockedFile::open(&config.probe.path)?;
    if probe.sha256 != config.probe.sha256 {
        return Err(OracleError::HashMismatch {
            what: "FP probe",
            path: probe.path.display().to_string(),
            frozen: config.probe.sha256.clone(),
            found: probe.sha256.clone(),
        });
    }
    super::probe::check_probe(&probe.bytes)?;

    // Candidate image, its identities, and the case filter.
    let mut candidate_file = None;
    let mut candidate_spec = None;
    let mut selected: Option<BTreeSet<String>> = None;
    if let Some(candidate) = candidate {
        let file = LockedFile::open(&candidate.dll)?;
        if file.sha256 != candidate.sha256 {
            return Err(OracleError::HashMismatch {
                what: "candidate DLL",
                path: file.path.display().to_string(),
                frozen: candidate.sha256.clone(),
                found: file.sha256.clone(),
            });
        }
        let (exports, imports) = check_image(&file.bytes)?;
        let spec = ImageSpec::new(&file.bytes, &exports, &imports, None)?;
        let identities: BTreeSet<String> = frozen
            .program
            .exports
            .iter()
            .map(|export| export.name.clone())
            .collect();
        for name in spec.exports.keys() {
            if !RUNTIME_EXPORTS.contains(&name.as_str()) && !identities.contains(name) {
                return Err(OracleError::Candidate {
                    reason: format!("export {name} is not an identity of {}", variant.program()),
                });
            }
        }
        check_dispatch(&candidate.imports, &spec, &module_spec)?;
        let wanted: BTreeSet<String> = match &candidate.exports {
            Some(list) => list.iter().cloned().collect(),
            None => spec
                .exports
                .keys()
                .filter(|name| !RUNTIME_EXPORTS.contains(&name.as_str()))
                .cloned()
                .collect(),
        };
        if let Some(missing) = wanted.iter().find(|name| !spec.exports.contains_key(*name)) {
            return Err(OracleError::Candidate {
                reason: format!("the candidate does not export {missing}"),
            });
        }
        selected = Some(wanted);
        candidate_file = Some(file);
        candidate_spec = Some(spec);
    }
    if let Some(selection) = native_selection {
        let wanted: BTreeSet<String> = match &selection.exports {
            Some(list) => list.iter().cloned().collect(),
            None => module_spec.exports.keys().cloned().collect(),
        };
        if let Some(missing) = wanted.iter().find(|name| {
            !frozen
                .program
                .exports
                .iter()
                .any(|export| export.name == **name)
        }) {
            return Err(OracleError::Plan {
                reason: format!("{missing} is not an identity of {}", variant.program()),
            });
        }
        selected = Some(wanted);
    }

    let target = if candidate.is_some() {
        "candidate"
    } else {
        "module"
    };
    let call_exports = candidate_spec
        .as_ref()
        .map_or(&module_spec.exports, |spec| &spec.exports);
    let case_filter = candidate
        .and_then(|candidate| candidate.cases.clone())
        .or_else(|| native_selection.and_then(|selection| selection.cases.clone()));
    let select = |export: &str, case: &str| {
        selected
            .as_ref()
            .is_none_or(|wanted| wanted.contains(export))
            && case_filter.as_ref().is_none_or(|cases| {
                cases
                    .iter()
                    .any(|(want_export, want_case)| want_export == export && want_case == case)
            })
    };
    let prepared = prepare_cases(
        frozen.program,
        &frozen.plan,
        &ARENA_LAYOUT,
        target,
        call_exports,
        &select,
    );

    // Child spec.
    fs::create_dir_all(&config.work_dir).map_err(|source| OracleError::Io {
        path: config.work_dir.clone(),
        source,
    })?;
    let work_dir = msvc::plain_path(&fs::canonicalize(&config.work_dir).map_err(|source| {
        OracleError::Io {
            path: config.work_dir.clone(),
            source,
        }
    })?);
    let script = work_dir.join("oracle_child.py");
    fs::write(&script, child).map_err(|source| OracleError::Io {
        path: script.clone(),
        source,
    })?;
    let child_sha256 = sha256_hex(child.as_bytes());
    let mut module_json = module_spec.to_json(&module.path.display().to_string(), &module.sha256);
    if let Some(candidate) = candidate {
        module_json["patch"] = json!(candidate.patch);
        if let Some(base) = candidate.avoid_module_base {
            module_json["avoid"] = json!(base);
        }
    }
    let candidate_json = match (&candidate_file, &candidate_spec) {
        (Some(file), Some(spec)) => {
            let mut value = spec.to_json(&file.path.display().to_string(), &file.sha256);
            if let Some(rva) = spec.exports.get(IMAGE_BASE_VARIABLE) {
                value["image_base_variable"] = json!(rva);
            }
            if let Some(candidate) = candidate
                && !candidate.imports.is_empty()
            {
                value["import_table"] = json!({
                    "slots": spec.exports.get(IMPORT_SLOTS),
                    "names": spec.exports.get(IMPORT_NAMES),
                    "entries": candidate.imports.iter().map(|(dll, symbol)| json!({
                        "dll": dll,
                        "symbol": symbol,
                    })).collect::<Vec<_>>(),
                });
            }
            value
        }
        _ => Value::Null,
    };
    // A candidate skips the cases the native run lost to a timeout or a
    // child exit and starts a fresh child after each, as the native run
    // did, so module and heap state evolve through the same segments.
    let splits: BTreeSet<usize> = candidate
        .map(|candidate| {
            prepared
                .iter()
                .enumerate()
                .filter(|(_, case)| {
                    candidate
                        .split_after
                        .iter()
                        .any(|(export, id)| *export == case.export && *id == case.case)
                })
                .map(|(index, _)| index)
                .collect()
        })
        .unwrap_or_default();
    let runnable: Vec<(usize, &Value)> = prepared
        .iter()
        .enumerate()
        .filter(|(index, _)| !splits.contains(index))
        .filter_map(|(index, case)| case.spec.as_ref().ok().map(|spec| (index, spec)))
        .collect();
    let mut spec = json!({
        "protocol": PROTOCOL,
        "mode": if candidate.is_some() { "candidate" } else { "native" },
        "arena": {
            "bases": config.arena_bases,
            "required_index": candidate.and_then(|candidate| candidate.arena_index),
            "reserve": ARENA_LAYOUT.reserve,
            "plan_bytes": ARENA_LAYOUT.plan_bytes,
            "scratch_offset": ARENA_LAYOUT.scratch_offset,
            "scratch_bytes": ARENA_LAYOUT.scratch_bytes,
            "heap_offset": ARENA_LAYOUT.heap_offset,
            "heap_bytes": ARENA_LAYOUT.heap_bytes,
            "guard_fill": GUARD_FILL,
        },
        "allocator": {
            "alignment": HEAP_ALIGNMENT,
            "malloc_fill": MALLOC_FILL,
            "free_fill": FREE_FILL,
        },
        "probe": {"path": probe.path.display().to_string(), "sha256": probe.sha256},
        "module": module_json,
        "candidate": candidate_json,
        "cases": [],
    });

    // Segments: one child runs the cases in plan order until it finishes,
    // or until a case kills it (a hang past the per-case timeout, or a
    // crash). That case is recorded as lost and a fresh child continues
    // with the next case.
    let boundaries: BTreeSet<usize> = (1..runnable.len())
        .filter(|&position| {
            let (before, after) = (runnable[position - 1].0, runnable[position].0);
            splits.iter().any(|split| *split > before && *split < after)
        })
        .collect();
    let mut first: Option<ChildOutcome> = None;
    let mut child_cases: Vec<(usize, CaseLine)> = Vec::new();
    let mut missing: BTreeMap<usize, String> = BTreeMap::new();
    for index in &splits {
        missing.insert(*index, super::compare::SKIPPED_NATIVE_RESTART.to_owned());
    }
    let mut restarts = Vec::new();
    let mut stderr = String::new();
    let mut peak = None;
    let mut position = 0usize;
    let mut segments = 0usize;
    let mut ranges_issue: Option<&'static str> = None;
    while position < runnable.len() {
        if segments == MAX_SEGMENTS {
            break;
        }
        segments += 1;
        let end = boundaries
            .range(position + 1..)
            .next()
            .copied()
            .unwrap_or(runnable.len());
        spec["cases"] = Value::Array(
            runnable[position..end]
                .iter()
                .map(|(_, spec)| (*spec).clone())
                .collect(),
        );
        let mut spec_line =
            serde_json::to_vec(&spec).map_err(|error| OracleError::Protocol(error.to_string()))?;
        spec_line.push(b'\n');
        let mut outcome = run_child(config, &work_dir, &script, &spec_line, end - position)?;
        stderr.push_str(&outcome.stderr);
        peak = peak.max(outcome.peak_memory);
        // Every child reports the job it runs in, not only the first, and
        // every candidate child's module copy is checked.
        if let Some(hello) = &outcome.hello {
            check_job(&config.limits, &hello.job)?;
            check_module_base(hello, &module_spec)?;
            if let Some(candidate) = candidate
                && let Some(issue) = check_module_copy(candidate, hello, &module_spec)?
            {
                ranges_issue = Some(issue);
            }
        }
        let usable = outcome.hello.is_some()
            && outcome.refused.is_none()
            && outcome
                .hello
                .as_ref()
                .is_some_and(|hello| hello.arena_unavailable != Some(true));
        // A later child must match the first: the same arena base index
        // (it was required), the same import resolution, and the same
        // baseline; otherwise its cases are not usable evidence.
        let issue = match &first {
            None => None,
            Some(first) => segment_issue(first, &outcome),
        };
        let consistent = issue.is_none();
        let lines = std::mem::take(&mut outcome.cases);
        let received = lines.len();
        if usable && consistent {
            for line in lines {
                let Some((prepared_index, _)) = runnable.get(position + line.i) else {
                    return Err(OracleError::Protocol(format!(
                        "case index {} out of range",
                        line.i
                    )));
                };
                child_cases.push((*prepared_index, line));
            }
        }
        let ended = outcome.ended.clone();
        let is_first = first.is_none();
        if is_first {
            // Later children must get the base index this one got.
            if let Some(index) = outcome.hello.as_ref().and_then(|hello| hello.arena_index) {
                spec["arena"]["required_index"] = json!(index);
            }
            first = Some(outcome);
        }
        if !usable || !consistent {
            if !is_first {
                missing.insert(
                    runnable[position].0,
                    issue.unwrap_or("child_setup").to_owned(),
                );
            }
            break;
        }
        if position + received < end {
            let failed = position + received;
            let reason = ended.unwrap_or_else(|| "child_exit".to_owned());
            let case = &prepared[runnable[failed].0];
            restarts.push(format!("{}/{}", case.export, case.case));
            missing.insert(runnable[failed].0, reason);
            position = failed + 1;
        } else {
            position = end;
        }
    }
    let outcome = first.unwrap_or_else(|| ChildOutcome {
        hello: None,
        baseline: None,
        cases: Vec::new(),
        refused: None,
        ended: Some("no_cases".to_owned()),
        stderr: String::new(),
        peak_memory: None,
    });
    drop(probe);
    drop(candidate_file);

    // Assemble the record.
    let objects_origin: BTreeMap<u64, _> = module_spec
        .objects
        .iter()
        .map(|object| (object.rva, object.origin))
        .collect();
    let mut imports = Vec::new();
    let mut runtime = BTreeSet::new();
    let mut harness = HarnessRecord {
        runner_version: RUNNER_VERSION,
        protocol: PROTOCOL,
        child_sha256,
        probe_sha256: config.probe.sha256.clone(),
        python: None,
        job: None,
        locale: None,
    };
    let mut unavailable = outcome
        .refused
        .clone()
        .map(|reason| format!("refused:{reason}"));
    let mut fp_initial = None;
    let mut arena_index = None;
    let mut vcruntime = None;
    let module_base = outcome.hello.as_ref().and_then(|hello| hello.module_base);
    if let Some(hello) = &outcome.hello {
        harness.python = Some(hello.python.clone());
        harness.job = Some(hello.job);
        harness.locale = Some(hello.locale.clone());
        fp_initial = Some(hello.fp_initial);
        arena_index = hello.arena_index;
        stderr.insert_str(0, &format!("module load base {:?}\n", hello.module_base));
        check_job(&config.limits, &hello.job)?;
        if hello.arena_unavailable == Some(true) {
            unavailable = Some("arena".to_owned());
        }
        if let Some(candidate) = candidate {
            check_dispatch_report(&candidate.imports, hello, &module_spec)?;
        }
        if unavailable.is_none() {
            unavailable = ranges_issue.map(str::to_owned);
        }
        for (image, list) in [
            ("module", hello.imports.as_deref()),
            ("candidate", hello.candidate_imports.as_deref()),
            ("candidate_dispatch", hello.candidate_dispatch.as_deref()),
        ] {
            for item in list.unwrap_or_default() {
                if item.resolved.dll != item.dll {
                    return Err(OracleError::Protocol(format!(
                        "import {} resolved as {}",
                        item.dll, item.resolved.dll
                    )));
                }
                imports.push(ImportRecord {
                    image: image.to_owned(),
                    dll: item.dll.clone(),
                    symbol: item.symbol.clone(),
                    disposition: item.disposition,
                    module: Some(item.resolved.module.clone()),
                    location: Some(item.resolved.location.clone()),
                });
                let (_, sha256) = sha256_file(Path::new(&item.resolved.path), MAX_DLL_BYTES)
                    .map_err(|error| OracleError::Io {
                        path: PathBuf::from(&item.resolved.path),
                        source: io::Error::other(error.to_string()),
                    })?;
                runtime.insert(RuntimeModule {
                    module: item.resolved.module.clone(),
                    location: item.resolved.location.clone(),
                    sha256,
                });
            }
        }
        // Codex decision D1: the actual VCRUNTIME140.dll of the process,
        // System32 or the configured Python installation, with its digest.
        let resolved = locate_vcruntime(
            &hello.vcruntime,
            system_directory().as_deref(),
            config.python.parent(),
        )?;
        if runtime.iter().any(|module: &RuntimeModule| {
            module.module == VCRUNTIME && module.sha256 != resolved.sha256
        }) {
            return Err(OracleError::Protocol(
                "an import resolved to another VCRUNTIME140.dll than the process".to_owned(),
            ));
        }
        vcruntime = Some(resolved);
    } else if unavailable.is_none() {
        unavailable = Some(
            outcome
                .ended
                .clone()
                .unwrap_or_else(|| "child_exit".to_owned()),
        );
    }
    imports.sort_by(|a, b| (&a.image, &a.dll, &a.symbol).cmp(&(&b.image, &b.dll, &b.symbol)));

    let mut baseline = None;
    let mut baseline_matches_image = None;
    if let Some(line) = &outcome.baseline {
        let mut objects = line.objects.clone();
        for object in &mut objects {
            object.origin = objects_origin.get(&object.rva).copied().flatten();
        }
        let gaps = line.gaps.clone();
        let sha256 = sha256_hex(
            &serde_json::to_vec(&(&objects, &gaps))
                .map_err(|error| OracleError::Protocol(error.to_string()))?,
        );
        baseline_matches_image = Some(objects == expected_objects && gaps == expected_gaps);
        if !line.limits.is_empty() && candidate.is_none() && unavailable.is_none() {
            unavailable = Some(format!("baseline:{}", line.limits.join(",")));
        }
        baseline = Some(Baseline {
            sha256,
            objects,
            gaps,
        });
    }
    if candidate.is_none() && baseline_matches_image == Some(false) && unavailable.is_none() {
        unavailable = Some("baseline".to_owned());
    }

    let mut results: BTreeMap<usize, CaseResult> = BTreeMap::new();
    for (prepared_index, line) in child_cases {
        let mut result = line.into_result();
        for item in result.module_data.changed.iter_mut() {
            item.origin = objects_origin.get(&item.rva).copied().flatten();
        }
        results.insert(prepared_index, result);
    }
    let mut cases = Vec::with_capacity(prepared.len());
    for (index, prepared_case) in prepared.iter().enumerate() {
        cases.push(case_record(
            prepared_case,
            results.remove(&index),
            candidate.is_none(),
            unavailable.as_deref(),
            Some(
                missing
                    .get(&index)
                    .cloned()
                    .unwrap_or_else(|| "aborted".to_owned()),
            ),
        ));
    }
    let exports = export_entries(frozen.program, &frozen.plan, selected.as_ref());
    let summary = summarize(frozen.program, &exports, &cases);
    write_log(&work_dir, variant, &stderr, peak);

    Ok((
        OracleRecord {
            format: ORACLE_FORMAT.to_owned(),
            version: ORACLE_VERSION,
            corpus: CORPUS_NAME.to_owned(),
            variant: variant.to_string(),
            mode: if candidate.is_some() {
                OracleMode::Candidate
            } else {
                OracleMode::Native
            },
            sources: RecordSources {
                freeze_sha256: sha256_hex(&frozen.record.to_bytes()),
                manifest_sha256: frozen.record.manifest_sha256.clone(),
                toolchain_id: frozen.record.toolchain_id.clone(),
                dll_sha256: module.sha256.clone(),
                truth_sha256: frozen.frozen.truth.sha256.clone(),
                inputs_sha256: frozen.frozen.inputs_sha256.clone(),
                selection_sha256: frozen.frozen.selection_sha256.clone(),
            },
            selection: native_selection.map(|selection| Selection {
                exports: selected
                    .as_ref()
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default(),
                cases: selection.cases.as_ref().map(|cases| {
                    cases
                        .iter()
                        .map(|(export, case)| format!("{export}/{case}"))
                        .collect()
                }),
            }),
            candidate: candidate.map(|candidate| CandidateSource {
                dll_sha256: candidate.sha256.clone(),
                exports: selected
                    .as_ref()
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default(),
                cases: candidate.cases.as_ref().map(|cases| {
                    cases
                        .iter()
                        .map(|(export, case)| format!("{export}/{case}"))
                        .collect()
                }),
                patched: candidate.patch.clone(),
            }),
            harness,
            arena: ArenaRecord {
                bases: config
                    .arena_bases
                    .iter()
                    .map(|base| format!("{base:#018x}"))
                    .collect(),
                base_index: arena_index,
                reserve: ARENA_LAYOUT.reserve,
                plan_bytes: ARENA_LAYOUT.plan_bytes,
                scratch_offset: ARENA_LAYOUT.scratch_offset,
                scratch_bytes: ARENA_LAYOUT.scratch_bytes,
                heap_offset: ARENA_LAYOUT.heap_offset,
                heap_bytes: ARENA_LAYOUT.heap_bytes,
                guard_fill: GUARD_FILL,
            },
            allocator: AllocatorRecord {
                kind: "bump".to_owned(),
                version: 1,
                alignment: HEAP_ALIGNMENT,
                malloc_fill: MALLOC_FILL,
                free_fill: FREE_FILL,
                rules: ALLOCATOR_RULES
                    .iter()
                    .map(|rule| (*rule).to_owned())
                    .collect(),
            },
            module: ModuleRecord {
                preferred_base: module_spec.preferred_base,
                image_size: module_spec.image_size,
            },
            imports,
            runtime: runtime.into_iter().collect(),
            vcruntime,
            fp_initial,
            baseline,
            baseline_matches_image,
            exports,
            cases,
            unavailable,
            restarts,
            summary,
        },
        module_base,
    ))
}

/// Checks one child's module (native or copy): refused (a protocol error)
/// unless the child reports that it reserved the image's preferred range
/// first and the module lies wholly apart from that range (protocol 5), so
/// a raw preferred-base value is never a module address.
fn check_module_base(hello: &HelloLine, module: &ImageSpec) -> Result<(), OracleError> {
    let Some(loaded) = hello.module_base else {
        return Ok(());
    };
    if hello.preferred_avoided != Some(module.preferred_base)
        || !disjoint(loaded, module.preferred_base, module.image_size)
    {
        return Err(OracleError::Protocol(format!(
            "the module at {loaded:#x} was not kept away from its preferred range at {:#x}",
            module.preferred_base
        )));
    }
    Ok(())
}

/// Checks one candidate child's module copy: refused (a protocol error)
/// unless it was kept out of [`Candidate::avoid_module_base`]'s range;
/// `Some(issue)` when it overlaps its preferred range without being at it
/// ([`image_ranges_issue`]).
fn check_module_copy(
    candidate: &Candidate,
    hello: &HelloLine,
    module: &ImageSpec,
) -> Result<Option<&'static str>, OracleError> {
    let Some(loaded) = hello.module_base else {
        return Ok(None);
    };
    if let Some(avoid) = candidate.avoid_module_base
        && (hello.module_avoided != Some(avoid) || !disjoint(loaded, avoid, module.image_size))
    {
        return Err(OracleError::Protocol(format!(
            "the module copy at {loaded:#x} was not kept away from the native module at {avoid:#x}"
        )));
    }
    Ok(image_ranges_issue(
        loaded,
        module.preferred_base,
        module.image_size,
    ))
}

/// Why a later child's cases are not usable with the first child's, if
/// they are not: `arena` (no base, or not the first child's base index),
/// `segment_runtime` (an import resolved differently), `segment_baseline`
/// (a different module baseline), or `child_setup` (no hello).
fn segment_issue(first: &ChildOutcome, later: &ChildOutcome) -> Option<&'static str> {
    let (Some(known), Some(hello)) = (&first.hello, &later.hello) else {
        return Some("child_setup");
    };
    if hello.arena_unavailable == Some(true) || hello.arena_index != known.arena_index {
        return Some("arena");
    }
    let resolution =
        |list: &Option<Vec<ImportLine>>| -> Vec<(String, String, Disposition, String)> {
            list.iter()
                .flatten()
                .map(|item| {
                    (
                        item.dll.clone(),
                        item.symbol.clone(),
                        item.disposition,
                        item.resolved.path.to_lowercase(),
                    )
                })
                .collect()
        };
    if resolution(&hello.imports) != resolution(&known.imports)
        || resolution(&hello.candidate_imports) != resolution(&known.candidate_imports)
        || resolution(&hello.candidate_dispatch) != resolution(&known.candidate_dispatch)
        || hello.vcruntime.path.to_lowercase() != known.vcruntime.path.to_lowercase()
    {
        return Some("segment_runtime");
    }
    match (&first.baseline, &later.baseline) {
        (Some(known), Some(line)) if known.objects == line.objects && known.gaps == line.gaps => {
            None
        }
        _ => Some("segment_baseline"),
    }
}

fn check_job(limits: &JobLimits, report: &JobReport) -> Result<(), OracleError> {
    let ok = report.flags & LIMIT_FLAGS == LIMIT_FLAGS
        && report.active_processes == limits.active_processes
        && report.user_time_100ns == limits.user_time_100ns
        && report.process_memory == limits.process_memory;
    if ok {
        Ok(())
    } else {
        Err(OracleError::Job(format!(
            "the child reports limits {report:?}, expected {limits:?} with flags {LIMIT_FLAGS:#x}"
        )))
    }
}

/// The record of one prepared case.
fn case_record(
    prepared: &PreparedCase,
    result: Option<CaseResult>,
    native: bool,
    whole_run: Option<&str>,
    missing: Option<String>,
) -> CaseRecord {
    let unavailable = |reason: String, result: Option<CaseResult>| CaseRecord {
        export: prepared.export.clone(),
        case: prepared.case.clone(),
        status: CaseStatus::Unavailable,
        reason: Some(reason),
        result,
    };
    if let Err(reason) = &prepared.spec {
        return unavailable((*reason).to_owned(), None);
    }
    if let Some(reason) = whole_run {
        return unavailable(reason.to_owned(), result);
    }
    let Some(result) = result else {
        return unavailable(missing.unwrap_or_else(|| "child_exit".to_owned()), None);
    };
    if native {
        if let Some(limit) = result.limits.first() {
            return unavailable(limit.clone(), Some(result));
        }
        if result.fault.is_some() {
            return unavailable("native_fault".to_owned(), Some(result));
        }
        if !result.fp.unchanged() {
            return unavailable("native_fp_changed".to_owned(), Some(result));
        }
    }
    CaseRecord {
        export: prepared.export.clone(),
        case: prepared.case.clone(),
        status: CaseStatus::Recorded,
        reason: None,
        result: Some(result),
    }
}

fn export_entries(
    program: &Program,
    plan: &InputPlan,
    selected: Option<&BTreeSet<String>>,
) -> Vec<ExportEntry> {
    program
        .exports
        .iter()
        .map(|export| {
            let planned = plan
                .exports
                .iter()
                .find(|item| item.name == export.name)
                .map_or(0, |item| item.cases.len() as u32);
            let status = if !export.oracle {
                ExportStatus::NoOracle
            } else if planned == 0 {
                ExportStatus::NoPlan
            } else if selected.is_some_and(|set| !set.contains(&export.name)) {
                ExportStatus::NotSelected
            } else {
                ExportStatus::Planned
            };
            ExportEntry {
                name: export.name.clone(),
                oracle: export.oracle,
                planned_cases: planned,
                status,
            }
        })
        .collect()
}

fn summarize(program: &Program, exports: &[ExportEntry], cases: &[CaseRecord]) -> Summary {
    let mut unavailable = BTreeMap::new();
    let mut recorded = 0;
    let mut faults = 0;
    for case in cases {
        match case.status {
            CaseStatus::Recorded => recorded += 1,
            CaseStatus::Unavailable => {
                *unavailable
                    .entry(case.reason.clone().unwrap_or_default())
                    .or_insert(0) += 1;
            }
        }
        if case
            .result
            .as_ref()
            .is_some_and(|result| result.fault.is_some())
        {
            faults += 1;
        }
    }
    let unvalidated = exports
        .iter()
        .filter(|entry| {
            entry.status == ExportStatus::NoOracle
                || entry.status == ExportStatus::NoPlan
                || (entry.status == ExportStatus::Planned
                    && !cases.iter().any(|case| {
                        case.export == entry.name && case.status == CaseStatus::Recorded
                    }))
        })
        .map(|entry| entry.name.clone())
        .collect();
    Summary {
        identities: program.exports.len() as u32,
        planned_cases: cases.len() as u32,
        recorded,
        unavailable,
        faults,
        unvalidated,
    }
}

fn write_log(work_dir: &Path, variant: &VariantId, stderr: &str, peak: Option<u64>) {
    let path = work_dir.join(format!("{variant}.log"));
    let text = format!(
        "variant {variant}\npeak process memory {}\n--- child stderr ---\n{stderr}",
        peak.map_or("unknown".to_owned(), |bytes| bytes.to_string())
    );
    let _ = fs::write(path, text);
}

// ---------------------------------------------------------------------------
// The child
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Tag {
    t: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedLine {
    dll: String,
    module: String,
    location: String,
    path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportLine {
    dll: String,
    symbol: String,
    disposition: Disposition,
    resolved: ResolvedLine,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HelloLine {
    #[allow(dead_code)]
    t: String,
    python: String,
    job: JobReport,
    locale: String,
    fp_initial: FpInitial,
    arena_index: Option<u32>,
    #[serde(default)]
    arena_unavailable: Option<bool>,
    #[serde(default)]
    module_base: Option<u64>,
    /// The native module base the child kept the copy away from
    /// (protocol 4).
    #[serde(default)]
    module_avoided: Option<u64>,
    /// The preferred base whose range the child reserved before loading
    /// the module (protocol 5).
    #[serde(default)]
    preferred_avoided: Option<u64>,
    #[serde(default)]
    imports: Option<Vec<ImportLine>>,
    #[serde(default)]
    candidate_imports: Option<Vec<ImportLine>>,
    /// The candidate's dispatch slots, in slot order, each with the module
    /// import whose interposed slot it holds (protocol 3).
    #[serde(default)]
    candidate_dispatch: Option<Vec<ImportLine>>,
    /// The process's `VCRUNTIME140.dll` (protocol 2).
    vcruntime: VcruntimeLine,
}

/// Where the child process resolved `VCRUNTIME140.dll` (Codex decision D1).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VcruntimeLine {
    location: String,
    path: String,
}

/// The system directory of this 64-bit process, `%SystemRoot%\System32`:
/// what `GetSystemDirectoryW` returns, without a new `unsafe` call. The
/// child gets the same `SystemRoot` ([`child_command`]) and asks
/// `GetSystemDirectoryW` itself; if the two ever disagree,
/// [`locate_vcruntime`] refuses rather than trusting either label.
fn system_directory() -> Option<PathBuf> {
    std::env::var_os("SystemRoot").map(|root| PathBuf::from(root).join("System32"))
}

/// Checks the child's `VCRUNTIME140.dll` report against the runner's own
/// view (Codex decision D1) and returns the record entry.
///
/// The runner opens the reported file with [`LockedFile::open`] (no write
/// or delete sharing) and keeps it open for the whole check: nobody can
/// write, replace, delete, or rename it (rename needs delete access) while
/// its directory is checked and its bytes are hashed, and the digest is of
/// the bytes read through that handle. The file's canonical path must be
/// named `vcruntime140.dll` and its parent directory must be, compared
/// case-insensitively after canonicalization, either `system_dir` (label
/// `system32`) or `python_dir`, the directory of the configured Python
/// executable (label `python`). The label is derived from which one
/// matched; a path in neither, or a child label that disagrees, is a
/// protocol refusal.
fn locate_vcruntime(
    reported: &VcruntimeLine,
    system_dir: Option<&Path>,
    python_dir: Option<&Path>,
) -> Result<RuntimeModule, OracleError> {
    let refuse = |why: String| {
        OracleError::Protocol(format!(
            "VCRUNTIME140.dll resolved as {} ({}): {why}",
            reported.path, reported.location
        ))
    };
    let file = LockedFile::open(Path::new(&reported.path))?;
    let folded = |path: &Path| path.to_string_lossy().to_lowercase();
    let canonical = |dir: Option<&Path>| {
        dir.filter(|dir| !dir.as_os_str().is_empty())
            .and_then(|dir| fs::canonicalize(dir).ok())
            .map(|dir| folded(&msvc::plain_path(&dir)))
    };
    let named = file
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(VCRUNTIME));
    if !named {
        return Err(refuse(format!(
            "{} is not {VCRUNTIME}",
            file.path.display()
        )));
    }
    let parent = file.path.parent().map(folded);
    let location = if parent.is_some() && parent == canonical(system_dir) {
        "system32"
    } else if parent.is_some() && parent == canonical(python_dir) {
        "python"
    } else {
        return Err(refuse(format!(
            "{} is in neither the system directory nor the Python directory",
            file.path.display()
        )));
    };
    if reported.location != location {
        return Err(refuse(format!("the runner found it in {location}")));
    }
    Ok(RuntimeModule {
        module: VCRUNTIME.to_owned(),
        location: location.to_owned(),
        sha256: file.sha256.clone(),
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineLine {
    #[allow(dead_code)]
    t: String,
    objects: Vec<DataState>,
    gaps: Vec<DataState>,
    limits: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedLine {
    #[allow(dead_code)]
    t: String,
    reason: String,
    detail: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseLine {
    #[allow(dead_code)]
    t: String,
    i: usize,
    ret: ReturnValue,
    memory: MemoryDiff,
    module_data: ModuleDiff,
    events: EventLog,
    fp: FpCall,
    fault: Option<Fault>,
    limits: Vec<String>,
}

impl CaseLine {
    fn into_result(self) -> CaseResult {
        CaseResult {
            ret: self.ret,
            memory: self.memory,
            module_data: self.module_data,
            events: self.events,
            fp: self.fp,
            fault: self.fault,
            limits: self.limits,
        }
    }
}

/// What one child run produced.
struct ChildOutcome {
    hello: Option<HelloLine>,
    baseline: Option<BaselineLine>,
    cases: Vec<CaseLine>,
    refused: Option<String>,
    /// Why the run ended early (`timeout`, `child_exit`, `output_limit`).
    ended: Option<String>,
    stderr: String,
    peak_memory: Option<u64>,
}

fn run_child(
    config: &OracleConfig,
    work_dir: &Path,
    script: &Path,
    spec_line: &[u8],
    expected_cases: usize,
) -> Result<ChildOutcome, OracleError> {
    let job = Job::new(&config.limits).map_err(|error| OracleError::Job(error.to_string()))?;
    let mut child = child_command(config, work_dir, script)
        .spawn()
        .map_err(|source| OracleError::Io {
            path: config.python.clone(),
            source,
        })?;
    if let Err(error) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(OracleError::Job(error.to_string()));
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (sender, receiver) = mpsc::channel::<Result<Vec<u8>, String>>();
    let reader = thread::spawn(move || read_lines(stdout, &sender));
    let stderr_reader = thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(stream) = stderr {
            let _ = stream.take(MAX_STDERR_BYTES as u64).read_to_end(&mut text);
        }
        String::from_utf8_lossy(&text).into_owned()
    });
    let wrote = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(spec_line).and_then(|()| stdin.flush()));
    let deadline = Instant::now() + config.wall;
    let mut outcome = ChildOutcome {
        hello: None,
        baseline: None,
        cases: Vec::with_capacity(expected_cases),
        refused: None,
        ended: None,
        stderr: String::new(),
        peak_memory: None,
    };
    let mut done = false;
    if let Some(Err(error)) = wrote {
        outcome.ended = Some(format!("spec_write:{}", error.kind()));
    }
    let mut last_line = Instant::now();
    while !done && outcome.ended.is_none() {
        let now = Instant::now();
        let limit = deadline.min(last_line + config.case_timeout);
        if now >= limit {
            outcome.ended = Some("timeout".to_owned());
            break;
        }
        match receiver.recv_timeout(limit - now) {
            Ok(Ok(line)) => {
                last_line = Instant::now();
                let tag: Tag = serde_json::from_slice(&line)
                    .map_err(|error| OracleError::Protocol(format!("unreadable line: {error}")))?;
                let parse_error = |error: serde_json::Error| {
                    OracleError::Protocol(format!("{} line: {error}", tag.t))
                };
                match tag.t.as_str() {
                    "hello" => {
                        outcome.hello = Some(serde_json::from_slice(&line).map_err(parse_error)?)
                    }
                    "baseline" => {
                        outcome.baseline =
                            Some(serde_json::from_slice(&line).map_err(parse_error)?);
                    }
                    "case" => {
                        let case: CaseLine = serde_json::from_slice(&line).map_err(parse_error)?;
                        if case.i != outcome.cases.len() {
                            return Err(OracleError::Protocol(format!(
                                "case {} arrived out of order",
                                case.i
                            )));
                        }
                        outcome.cases.push(case);
                    }
                    "refused" => {
                        let refused: RefusedLine =
                            serde_json::from_slice(&line).map_err(parse_error)?;
                        outcome
                            .stderr
                            .push_str(&format!("refused: {} {}\n", refused.reason, refused.detail));
                        outcome.refused = Some(refused.reason);
                        done = true;
                    }
                    "done" => done = true,
                    other => {
                        return Err(OracleError::Protocol(format!(
                            "unknown line kind {other:?}"
                        )));
                    }
                }
            }
            Ok(Err(reason)) => outcome.ended = Some(reason),
            Err(mpsc::RecvTimeoutError::Timeout) => outcome.ended = Some("timeout".to_owned()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                outcome.ended = Some("child_exit".to_owned());
            }
        }
    }
    if outcome.ended.is_some() {
        let _ = child.kill();
    }
    let status = wait_with_deadline(
        &mut child,
        deadline.max(Instant::now()) + Duration::from_secs(5),
    );
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    outcome.peak_memory = job.peak_process_memory().ok();
    drop(job);
    let _ = reader.join();
    let stderr_text = stderr_reader.join().unwrap_or_default();
    outcome.stderr.push_str(&stderr_text);
    if !done && outcome.ended.is_none() {
        outcome.ended = Some("child_exit".to_owned());
    }
    Ok(outcome)
}

fn wait_with_deadline(child: &mut Child, deadline: Instant) -> Option<std::process::ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => return None,
        }
    }
}

/// Reads newline-separated lines under [`MAX_LINE_BYTES`] and
/// [`MAX_OUTPUT_BYTES`]; an over-long line or output ends the run.
fn read_lines(
    stdout: Option<std::process::ChildStdout>,
    sender: &mpsc::Sender<Result<Vec<u8>, String>>,
) {
    let Some(stdout) = stdout else {
        return;
    };
    let mut reader = BufReader::with_capacity(1 << 16, stdout);
    let mut total = 0usize;
    loop {
        let mut line = Vec::new();
        let read = (&mut reader)
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line);
        match read {
            Ok(0) => return,
            Ok(count) => {
                total += count;
                if total > MAX_OUTPUT_BYTES || (count > MAX_LINE_BYTES && !line.ends_with(b"\n")) {
                    let _ = sender.send(Err("output_limit".to_owned()));
                    return;
                }
                while line
                    .last()
                    .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
                {
                    line.pop();
                }
                if sender.send(Ok(line)).is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

// ---------------------------------------------------------------------------
// Frozen DLLs
// ---------------------------------------------------------------------------

/// The frozen DLL of `variant` under `cache_root`: reused when the WP4
/// driver's build directory already holds a DLL with the frozen SHA-256,
/// built with the frozen recipe otherwise, and refused unless the result
/// has the frozen SHA-256.
pub fn frozen_dll(
    corpus: &Corpus,
    record: &FreezeRecord,
    variant: &VariantId,
    toolchain: &MsvcToolchain,
    toolchain_id: &ToolchainId,
    cache_root: &Path,
) -> Result<PathBuf, OracleError> {
    let frozen = record
        .variants
        .iter()
        .find(|frozen| frozen.variant == *variant)
        .ok_or_else(|| OracleError::UnknownVariant(variant.to_string()))?;
    if toolchain_id.digest() != record.toolchain_id {
        return Err(OracleError::Build(format!(
            "the local toolchain id {} differs from the frozen {}",
            toolchain_id.digest(),
            record.toolchain_id
        )));
    }
    let plan = msvc::plan(corpus, variant, toolchain)
        .map_err(|error| OracleError::Build(error.to_string()))?;
    let digest = plan.input_digest(toolchain_id);
    if digest != frozen.input_digest {
        return Err(OracleError::Build(format!(
            "the build input digest {digest} differs from the frozen {}",
            frozen.input_digest
        )));
    }
    let existing = cache_root
        .join(&digest)
        .join("build")
        .join(format!("{}.dll", plan.stem));
    if existing.is_file()
        && sha256_file(&existing, MAX_DLL_BYTES).is_ok_and(|(_, sha)| sha == frozen.dll_sha256)
    {
        return Ok(existing);
    }
    let built = msvc::build_plan(
        &plan,
        corpus,
        toolchain,
        toolchain_id,
        cache_root,
        BuildOptions { debug_info: true },
    )
    .map_err(|error| OracleError::Build(error.to_string()))?;
    if built.dll_sha256 != frozen.dll_sha256 {
        return Err(OracleError::HashMismatch {
            what: "built DLL",
            path: built.dll.display().to_string(),
            frozen: frozen.dll_sha256.clone(),
            found: built.dll_sha256,
        });
    }
    Ok(built.dll)
}

/// SHA-256 of `bytes` as lowercase hex (re-exported for tests that build
/// candidates).
pub fn sha256_of(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory with `system`, `python`, and `elsewhere`, each
    /// holding a `vcruntime140.dll`, and `system\other.dll`.
    fn layout(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("aletheia-vcruntime-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["system", "python", "elsewhere"] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::write(root.join(dir).join("vcruntime140.dll"), dir.as_bytes()).unwrap();
        }
        fs::write(root.join("system").join("other.dll"), b"other").unwrap();
        root
    }

    fn line(path: &Path, location: &str) -> VcruntimeLine {
        VcruntimeLine {
            location: location.to_owned(),
            path: path.display().to_string(),
        }
    }

    /// A module copy at its preferred range or wholly apart from it is
    /// usable with preferred-base addresses; a partial overlap is not.
    #[test]
    fn image_ranges_are_identical_or_disjoint() {
        let preferred = 0x1_8000_0000;
        let size = 0xd000;
        assert_eq!(image_ranges_issue(preferred, preferred, size), None);
        assert_eq!(image_ranges_issue(0x7ff8_1234_0000, preferred, size), None);
        assert_eq!(image_ranges_issue(preferred + size, preferred, size), None);
        assert_eq!(image_ranges_issue(preferred - size, preferred, size), None);
        for loaded in [preferred + 0x1000, preferred - 0x1000, preferred + size - 1] {
            assert_eq!(
                image_ranges_issue(loaded, preferred, size),
                Some("image_ranges")
            );
        }
        assert_eq!(image_ranges_issue(u64::MAX - 0x10, preferred, size), None);
        assert!(disjoint(0x1000, 0x3000, 0x2000));
        assert!(!disjoint(0x1000, 0x2fff, 0x2000));
        assert!(!disjoint(0x1000, 0x1000, 0x2000));
    }

    const PREFERRED: u64 = 0x1_8000_0000;
    const SIZE: u64 = 0xd000;

    fn module_spec() -> ImageSpec {
        ImageSpec {
            image_size: SIZE,
            preferred_base: PREFERRED,
            exports: BTreeMap::new(),
            code: Vec::new(),
            objects: Vec::new(),
            gaps: Vec::new(),
            imports: Vec::new(),
        }
    }

    /// A hello line with the module fields given.
    fn hello(module_base: Option<u64>, avoided: Option<u64>, preferred: Option<u64>) -> HelloLine {
        let mut value = json!({
            "t": "hello",
            "python": "3.12.10",
            "job": {"flags": 0, "active_processes": 1, "user_time_100ns": 0, "process_memory": 0},
            "locale": "C",
            "fp_initial": {"mxcsr": 0x1f80, "x87_control": 0x27f},
            "arena_index": 0,
            "vcruntime": {"location": "system", "path": "C:\\Windows\\System32\\vcruntime140.dll"},
        });
        for (key, field) in [
            ("module_base", module_base),
            ("module_avoided", avoided),
            ("preferred_avoided", preferred),
        ] {
            if let Some(field) = field {
                value[key] = json!(field);
            }
        }
        serde_json::from_value(value).unwrap()
    }

    /// WP8 round 5, review L2(b): the module copy check refuses a copy the
    /// child did not report as kept away from the native module, and one
    /// that overlaps it whatever the child reports; it accepts a disjoint
    /// copy, a child without a module (no hello base), and a candidate with
    /// nothing to avoid.
    #[test]
    fn the_module_copy_must_be_kept_away_from_the_native_module() {
        let native = 0x7ff8_1000_0000;
        let module = module_spec();
        let avoiding = Candidate {
            avoid_module_base: Some(native),
            ..Candidate::default()
        };
        let refused = |hello: &HelloLine| {
            let error = check_module_copy(&avoiding, hello, &module).unwrap_err();
            assert_eq!(error.code(), "protocol");
            let text = error.to_string();
            assert!(text.contains("was not kept away"), "{text}");
        };
        // Not reported as avoided (module_avoided None), at or away from
        // the native base.
        refused(&hello(Some(native), None, Some(PREFERRED)));
        refused(&hello(Some(native + 0x10_0000), None, Some(PREFERRED)));
        // Reported for another base.
        refused(&hello(
            Some(native + 0x10_0000),
            Some(native + 1),
            Some(PREFERRED),
        ));
        // Reported, but overlapping: at the native base, or partly.
        refused(&hello(Some(native), Some(native), Some(PREFERRED)));
        refused(&hello(Some(native + 0x1000), Some(native), Some(PREFERRED)));
        refused(&hello(
            Some(native - SIZE + 1),
            Some(native),
            Some(PREFERRED),
        ));
        // Disjoint and reported: accepted, with no range issue.
        for loaded in [native + SIZE, native - SIZE, 0x2_0000_0000] {
            assert_eq!(
                check_module_copy(
                    &avoiding,
                    &hello(Some(loaded), Some(native), Some(PREFERRED)),
                    &module
                )
                .unwrap(),
                None,
                "{loaded:#x}"
            );
        }
        // No module base in the hello: nothing to check here.
        assert_eq!(
            check_module_copy(&avoiding, &hello(None, None, None), &module).unwrap(),
            None
        );
        // Nothing to avoid: only the range rule applies.
        let plain = Candidate::default();
        assert_eq!(
            check_module_copy(&plain, &hello(Some(native), None, None), &module).unwrap(),
            None
        );
        assert_eq!(
            check_module_copy(
                &plain,
                &hello(Some(PREFERRED + 0x1000), None, None),
                &module
            )
            .unwrap(),
            Some("image_ranges")
        );
    }

    /// WP8 round 5, review M1: every child's module (native or copy) must
    /// be reported as kept away from its preferred range and lie wholly
    /// apart from it.
    #[test]
    fn no_module_may_sit_at_its_preferred_base() {
        let module = module_spec();
        let refused = |hello: &HelloLine| {
            let error = check_module_base(hello, &module).unwrap_err();
            assert_eq!(error.code(), "protocol");
            assert!(
                error
                    .to_string()
                    .contains("not kept away from its preferred range"),
                "{error}"
            );
        };
        refused(&hello(Some(PREFERRED), None, Some(PREFERRED)));
        refused(&hello(Some(PREFERRED + 0x1000), None, Some(PREFERRED)));
        refused(&hello(Some(PREFERRED - 0x1000), None, Some(PREFERRED)));
        // Apart from it, but not reported as reserved (an older child).
        refused(&hello(Some(0x7ff8_1000_0000), None, None));
        refused(&hello(Some(0x7ff8_1000_0000), None, Some(PREFERRED + 1)));
        for loaded in [PREFERRED + SIZE, PREFERRED - SIZE, 0x7ff8_1000_0000] {
            assert!(
                check_module_base(&hello(Some(loaded), None, Some(PREFERRED)), &module).is_ok(),
                "{loaded:#x}"
            );
        }
        assert!(check_module_base(&hello(None, None, None), &module).is_ok());
    }

    /// WP6 review S1: the runner derives the label from the directory the
    /// file is actually in, and refuses a path outside both approved
    /// directories or a child label that disagrees.
    #[test]
    fn the_runner_derives_the_vcruntime_location_itself() {
        let root = layout("derive");
        let system = root.join("system");
        let python = root.join("python");
        let locate = |path: &Path, label: &str| {
            locate_vcruntime(&line(path, label), Some(&system), Some(&python))
        };
        let found = locate(&system.join("vcruntime140.dll"), "system32").unwrap();
        assert_eq!(found.location, "system32");
        assert_eq!(found.module, VCRUNTIME);
        assert_eq!(found.sha256, sha256_hex(b"system"));
        let found = locate(&python.join("VCRUNTIME140.DLL"), "python").unwrap();
        assert_eq!(found.location, "python");
        assert_eq!(found.sha256, sha256_hex(b"python"));
        // Case-insensitive after canonicalization.
        let upper = PathBuf::from(system.display().to_string().to_uppercase());
        let found = locate_vcruntime(
            &line(&system.join("vcruntime140.dll"), "system32"),
            Some(&upper),
            Some(&python),
        )
        .unwrap();
        assert_eq!(found.location, "system32");
        // The child's label disagrees with where the file is.
        for (path, label) in [
            (system.join("vcruntime140.dll"), "python"),
            (python.join("vcruntime140.dll"), "system32"),
        ] {
            let error = locate(&path, label).unwrap_err();
            assert!(matches!(error, OracleError::Protocol(_)), "{error}");
        }
        // Neither approved directory, whatever the label says.
        for label in ["system32", "python"] {
            let error =
                locate(&root.join("elsewhere").join("vcruntime140.dll"), label).unwrap_err();
            assert!(matches!(error, OracleError::Protocol(_)), "{error}");
        }
        // Another file name in the system directory.
        assert!(locate(&system.join("other.dll"), "system32").is_err());
        // No system directory known: only the Python directory matches.
        assert!(
            locate_vcruntime(
                &line(&system.join("vcruntime140.dll"), "system32"),
                None,
                Some(&python)
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&root);
    }
}
