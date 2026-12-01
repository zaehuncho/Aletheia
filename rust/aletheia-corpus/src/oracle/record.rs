//! The native oracle record, format `aletheia.oracle` v2 (corpus WP6).
//!
//! Version 2 (the WP6 inputs fix) adds `sources.freeze_sha256` and
//! `sources.selection_sha256`, so the comparator can require both records
//! of a pair to come from the same accepted freeze, plan, and selection,
//! and `vcruntime`, the actual `VCRUNTIME140.dll` of the child process
//! (Codex decision D1).
//!
//! One record per variant (`program@recipe`) and run mode. It is written by
//! [`super::runner`] from the child's checked output and read back with
//! [`OracleRecord::load`] (bounded, `deny_unknown_fields`, format and
//! version first). Its JSON Schema is `test-corpus/schemas/oracle.schema.json`.
//!
//! The record is deterministic: it holds no time, no duration, no local
//! path, and no process id; its lists are in plan or image order and its
//! maps are sorted. Every pointer it holds is a [`PointerClass`], never a
//! raw address, except the arena base (fixed by the recorded list). An arena word
//! that holds an address inside the fixture image is written in its
//! preferred-base form, because the loader gives each child process its
//! own module base.
//!
//! What it holds, per variant:
//!
//! - the frozen sources it was made from (the freeze record itself, the
//!   corpus manifest, toolchain id, DLL, truth, plan, and selection
//!   SHA-256s) and the harness that made it (runner and
//!   child protocol versions, child script, FP probe, Python version, the job
//!   limits the child saw inside its job);
//! - the arena layout and the bump allocator's lifecycle semantics;
//! - every import of the fixture with its disposition (forwarded, logged, or
//!   substituted by the allocator) and the runtime module it resolved to,
//!   and the `VCRUNTIME140.dll` the child process resolved (System32 or the
//!   configured Python installation) with its SHA-256;
//! - the module baseline: every declared mutable object and the rest of the
//!   writable sections, pointer fields classified, with its SHA-256, and
//!   whether it equals the baseline computed from the frozen DLL bytes;
//! - every identity of the program ([`ExportEntry`]): planned, `oracle: false`,
//!   or without a plan, so nothing is dropped from the denominator;
//! - one [`CaseRecord`] per planned `(export, case)`, in plan order: the
//!   return, the arena diff, the module-data diff, the call events, the FP
//!   state before and after, any fault, and the oracle limits met; or the
//!   reason the case has no oracle evidence.

use std::collections::BTreeMap;
use std::path::Path;

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::envelope;
use crate::truth::DataOrigin;

/// `format` of an oracle record.
pub const ORACLE_FORMAT: &str = "aletheia.oracle";
/// The only oracle-record version this reader accepts.
pub const ORACLE_VERSION: u32 = 2;
/// Largest oracle record read, in bytes.
pub const MAX_RECORD_BYTES: u64 = 256 * 1024 * 1024;
/// Most runs one arena diff lists ([`MemoryDiff::runs`]).
pub const MAX_RUNS: usize = 64;
/// Most changed bytes the runs of one arena diff list, in all.
pub const MAX_RUN_BYTES: usize = 4096;
/// Most module-address words one arena diff lists.
pub const MAX_MODULE_WORDS: usize = 64;
/// Most events one case lists ([`EventLog::listed`]).
pub const MAX_LISTED_EVENTS: usize = 256;
/// The module name of [`OracleRecord::vcruntime`].
pub const VCRUNTIME: &str = "vcruntime140.dll";

/// An integer value of a return or an event: any value from `i64::MIN` to
/// `u64::MAX`, written as a plain JSON number. (A newtype rather than `i128`
/// because serde's buffered tagged-enum path carries no 128-bit integers.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Int(pub i128);

impl Serialize for Int {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Ok(value) = i64::try_from(self.0) {
            serializer.serialize_i64(value)
        } else if let Ok(value) = u64::try_from(self.0) {
            serializer.serialize_u64(value)
        } else {
            Err(serde::ser::Error::custom(
                "integer outside i64::MIN..=u64::MAX",
            ))
        }
    }
}

impl<'de> Deserialize<'de> for Int {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IntVisitor;
        impl Visitor<'_> for IntVisitor {
            type Value = Int;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer from i64::MIN to u64::MAX")
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Int, E> {
                Ok(Int(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Int, E> {
                Ok(Int(value.into()))
            }
        }
        deserializer.deserialize_any(IntVisitor)
    }
}

/// Whose code a record ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleMode {
    /// The frozen corpus DLL itself.
    Native,
    /// A candidate DLL (recompiled C, or a hand-written stand-in in the
    /// negative tests) called in place of the frozen DLL, which is loaded
    /// once more as the module-data copy.
    Candidate,
}

/// How a pointer-typed value relates to the oracle's regions (frozen
/// README, "Pointer classes, unmatched targets, and module baselines").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case", deny_unknown_fields)]
pub enum PointerClass {
    Null {},
    /// `arena+offset` from the fixed arena base (plan, scratch, or heap
    /// region outside any allocation).
    Arena {
        offset: u64,
    },
    /// `heap#alloc+offset`: allocation `alloc` of the bump allocator.
    Heap {
        alloc: u64,
        offset: u64,
    },
    /// `module+rva` of the original image's data (in candidate mode: of the
    /// hash-checked copy), with the declared object holding it, if any.
    Module {
        rva: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        object: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        object_offset: Option<u64>,
    },
    /// The entry of a corpus function, by identity.
    Code {
        export: String,
    },
    /// Code of the image that is not an identity's entry (a static
    /// function), compared by class only.
    CodeInternal {},
    /// `stack#buffer+offset`: a caller stack buffer in order of first
    /// appearance within one case, and the offset from its lowest seen
    /// address.
    Stack {
        buffer: u64,
        offset: u64,
    },
    /// A harness callback of the case.
    Callback {
        id: String,
    },
    /// None of the above; never compares equal.
    Unmatched {},
}

/// One classified pointer inside a data range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointerField {
    /// Offset of the 8-byte field from the range's start.
    pub at: u64,
    pub value: PointerClass,
}

/// The bytes of a declared object or of an undeclared writable range:
/// `hex` with every pointer field zeroed, and the fields classified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataState {
    /// The declared object's name; absent for a range in no object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<DataOrigin>,
    pub rva: u64,
    pub hex: String,
    #[serde(default)]
    pub pointers: Vec<PointerField>,
}

/// The module baseline: every declared object and every undeclared
/// writable range before the first case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// SHA-256 of the canonical JSON of `[objects, gaps]`.
    pub sha256: String,
    pub objects: Vec<DataState>,
    pub gaps: Vec<DataState>,
}

/// One run of changed arena bytes: `hex` is the new content at `offset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRun {
    pub offset: u64,
    pub hex: String,
}

/// The arena diff of one case against the arena just before the call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryDiff {
    pub changed: bool,
    /// SHA-256 over every changed 4 KiB chunk: its 8-byte little-endian
    /// offset and the count of its module words (8 bytes each), the chunk's
    /// new bytes (module words in preferred-base form), then the arena
    /// offset of each of its module words (8 bytes each, protocol 5), so
    /// the class of a stored image address is part of the digest; SHA-256
    /// of nothing when unchanged.
    pub digest: String,
    /// The first changed runs, at most 64 runs and 4096 bytes.
    pub runs: Vec<ByteRun>,
    /// More changed bytes exist than `runs` lists.
    pub truncated: bool,
    /// Arena offsets of the changed chunks' 8-byte words that held an
    /// address inside the fixture image and are written in preferred-base
    /// form (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_words: Vec<u64>,
    /// With `module_words`: the digest with those words zeroed (their
    /// offsets still tagged), so two builds whose module addresses differ
    /// can still be compared on everything else (cross-variant control
    /// only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked_digest: Option<String>,
}

/// Declared objects a case changed (their new state) and undeclared
/// writable ranges that differ from the baseline after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleDiff {
    pub changed: Vec<DataState>,
    pub undeclared: Vec<DataState>,
}

/// An event argument or result: an integer, or a classified pointer with
/// the bytes behind it over the oracle-defined extent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub int: Option<Int>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptr: Option<PointerClass>,
    /// Bytes behind the pointer before the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Bytes the call left behind the pointer (an output extent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The pointer the call stored through this argument (zlib `in`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_ptr: Option<PointerClass>,
    /// `invalid` or `freed` for a heap pointer the allocator refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A logged or substituted import.
    Import,
    /// A harness callback.
    Callback,
}

/// One call event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub kind: EventKind,
    /// Import symbol or callback id.
    pub name: String,
    pub args: Vec<EventValue>,
    #[serde(default)]
    pub result: Option<EventValue>,
}

/// The events of one case, in call order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventLog {
    pub count: u64,
    /// SHA-256 over every event's canonical JSON line.
    pub digest: String,
    /// The first events, at most 256.
    pub listed: Vec<Event>,
    pub truncated: bool,
}

/// MXCSR and the x87 control word around one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpCall {
    pub mxcsr_before: u32,
    pub mxcsr_after: u32,
    pub x87_before: u32,
    pub x87_after: u32,
}

impl FpCall {
    /// Both control registers are unchanged by the call.
    pub fn unchanged(&self) -> bool {
        self.mxcsr_before == self.mxcsr_after && self.x87_before == self.x87_after
    }
}

/// A structured exception the call raised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fault {
    /// The NTSTATUS exception code (`0xc0000005` is an access violation).
    pub code: u32,
    /// `call`, or `import:<name>` for a fault inside a forwarded import.
    pub during: String,
    /// `read` or `write`, for an access violation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// The faulting address, classified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<PointerClass>,
}

/// The value a call returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReturnValue {
    /// The call faulted; there is no return.
    None {},
    Void {},
    /// Masked to the declared width and sign.
    Int {
        value: Int,
    },
    Pointer {
        value: PointerClass,
        /// For a module pointer: the NUL-terminated bytes it names (at most
        /// 256).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cstr: Option<String>,
    },
    /// A by-value aggregate: from RAX, or from the hidden return buffer.
    Record {
        hex: String,
    },
}

/// What one case observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResult {
    #[serde(rename = "return")]
    pub ret: ReturnValue,
    pub memory: MemoryDiff,
    pub module_data: ModuleDiff,
    pub events: EventLog,
    pub fp: FpCall,
    #[serde(default)]
    pub fault: Option<Fault>,
    /// Oracle limits the case met (`unmatched_pointer`, `stack_extent`,
    /// `heap_lifecycle`, ...), sorted. A native case with any limit has no
    /// oracle evidence.
    pub limits: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    /// The case ran and its observations are usable oracle evidence.
    Recorded,
    /// No oracle evidence; `reason` says why. Counted as unvalidated.
    Unavailable,
}

/// One planned `(export, case)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRecord {
    pub export: String,
    pub case: String,
    pub status: CaseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What the case observed; present whenever it ran, also when a limit
    /// made it unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<CaseResult>,
}

/// Why an identity has or lacks planned cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportStatus {
    Planned,
    /// `oracle: false` in `program.json` (design section 4.5).
    NoOracle,
    /// Marked for the oracle but absent from the plan.
    NoPlan,
    /// Not run in this candidate record (filtered out).
    NotSelected,
}

/// One identity of the program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportEntry {
    pub name: String,
    pub oracle: bool,
    pub planned_cases: u32,
    pub status: ExportStatus,
}

/// The frozen inputs a record was made from. The comparator requires both
/// records of a pair to agree on every field (and, given the freeze record,
/// each to equal its value there) before any case is compared
/// ([`super::compare::input_mismatch`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSources {
    /// SHA-256 of the accepted freeze record's bytes
    /// (`test-corpus/frozen/ordinary-v1.json`, as
    /// [`crate::freeze::FreezeRecord::to_bytes`] writes it).
    pub freeze_sha256: String,
    pub manifest_sha256: String,
    pub toolchain_id: String,
    /// The frozen DLL of the variant (in candidate mode: the module copy,
    /// which is the same file).
    pub dll_sha256: String,
    pub truth_sha256: String,
    /// The variant's plan (`inputs.json`).
    pub inputs_sha256: String,
    /// The variant's `selection.json`; `null` for a program without one
    /// (the gap programs). Always written; a record without it is refused.
    #[serde(deserialize_with = "Option::deserialize")]
    pub selection_sha256: Option<String>,
}

/// A byte patch applied to the module copy before its baseline (negative
/// tests only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub rva: u64,
    pub hex: String,
}

/// The identities and cases a native record ran, when it ran only some: a
/// native run of the same sequence as a partial candidate, because frozen
/// README section 3(b) needs both sides to run the same cases in plan order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub exports: Vec<String>,
    /// `export/case` filter, when only some cases ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cases: Option<Vec<String>>,
}

/// The candidate DLL of a candidate record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateSource {
    pub dll_sha256: String,
    /// Identities the candidate provides and that ran.
    pub exports: Vec<String>,
    /// `export/case` filter, when only some cases ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cases: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patched: Vec<Patch>,
}

/// The job limits the child read back from inside its job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobReport {
    pub flags: u32,
    pub active_processes: u32,
    pub user_time_100ns: i64,
    pub process_memory: u64,
}

/// The harness that made the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessRecord {
    pub runner_version: u32,
    pub protocol: u32,
    pub child_sha256: String,
    pub probe_sha256: String,
    /// `None` when the child never reported (it failed to start).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobReport>,
    /// What `setlocale(LC_ALL, "C")` returned in the child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// The arena layout (offsets from the base).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArenaRecord {
    /// The recorded base list, hex.
    pub bases: Vec<String>,
    /// Index of the base the child obtained; `None` when none was free.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_index: Option<u32>,
    pub reserve: u64,
    pub plan_bytes: u64,
    pub scratch_offset: u64,
    pub scratch_bytes: u64,
    pub heap_offset: u64,
    pub heap_bytes: u64,
    pub guard_fill: u8,
}

/// The bump allocator that answers the heap imports (Codex decision D2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllocatorRecord {
    pub kind: String,
    pub version: u32,
    pub alignment: u64,
    pub malloc_fill: u8,
    pub free_fill: u8,
    /// The lifecycle rules, one sentence each, exactly as implemented.
    pub rules: Vec<String>,
}

/// The fixture image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleRecord {
    /// The image base the arena diff writes module addresses in (the
    /// loader gives every child its own load base, which is never recorded
    /// here: it is in the run log only).
    pub preferred_base: u64,
    pub image_size: u64,
}

/// How an import is instrumented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Intrinsic family: left bound to the C runtime, compared by memory
    /// effect only, never as an event.
    Forward,
    /// Forwarded to the C runtime through a logging thunk: an ordered event.
    Log,
    /// Substituted by the bump allocator: an ordered event.
    Heap,
}

/// One import of the fixture (or of the candidate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRecord {
    /// `module`, `candidate`, or `candidate_dispatch` (a slot of the
    /// candidate's import dispatch table, holding the module's interposed
    /// import of this `dll!symbol`).
    pub image: String,
    pub dll: String,
    pub symbol: String,
    pub disposition: Disposition,
    /// The runtime module the loader bound it to (`ucrtbase.dll`,
    /// `vcruntime140.dll`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// `system32` or `python`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// One runtime module the imports resolved to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeModule {
    pub module: String,
    pub location: String,
    pub sha256: String,
}

/// FP control state of the child before the first case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpInitial {
    pub mxcsr: u32,
    pub x87_control: u32,
}

/// Counts over the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    /// Identities of the program (every export, planned or not).
    pub identities: u32,
    pub planned_cases: u32,
    pub recorded: u32,
    /// Unavailable cases by reason.
    pub unavailable: BTreeMap<String, u32>,
    pub faults: u32,
    /// Identities with no oracle evidence at all (`oracle: false`, no plan,
    /// or every case unavailable): counted as unvalidated, never dropped.
    pub unvalidated: Vec<String>,
}

/// One oracle record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleRecord {
    pub format: String,
    pub version: u32,
    pub corpus: String,
    pub variant: String,
    pub mode: OracleMode,
    pub sources: RecordSources,
    /// Native mode only: what ran, when the run was not the whole plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<Selection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<CandidateSource>,
    pub harness: HarnessRecord,
    pub arena: ArenaRecord,
    pub allocator: AllocatorRecord,
    pub module: ModuleRecord,
    pub imports: Vec<ImportRecord>,
    pub runtime: Vec<RuntimeModule>,
    /// The `VCRUNTIME140.dll` the child process resolved (Codex decision
    /// D1: System32 or the configured Python installation), with its
    /// SHA-256, whether or not the fixture imports it; module
    /// `vcruntime140.dll`. `None` when the child never reported. A paired
    /// comparison requires both records to hold it with the same digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcruntime: Option<RuntimeModule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp_initial: Option<FpInitial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Baseline>,
    /// Whether the observed baseline equals the one computed from the
    /// frozen DLL bytes and the truth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_matches_image: Option<bool>,
    pub exports: Vec<ExportEntry>,
    pub cases: Vec<CaseRecord>,
    /// Why the whole run has no oracle evidence (`arena`, `refused:<why>`,
    /// `child_start`, ...), when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// `export/case` of each case that ended a child (a hang past the
    /// per-case timeout or a crash); the next case ran in a fresh child.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restarts: Vec<String>,
    pub summary: Summary,
}

/// Why a record could not be read.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("{path}: {message}")]
    Invalid { path: String, message: String },
}

impl OracleRecord {
    /// The record's canonical bytes: pretty JSON and a final newline.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Reads a record through [`MAX_RECORD_BYTES`], checking the envelope
    /// first.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RecordError> {
        let path = path.as_ref();
        let invalid = |message: String| RecordError::Invalid {
            path: path.display().to_string(),
            message,
        };
        let bytes = envelope::read_bounded(path, MAX_RECORD_BYTES)
            .map_err(|error| invalid(format!("{error:?}")))?;
        Self::from_slice(&bytes).map_err(invalid)
    }

    /// Parses a record (envelope first, then the typed parse, then
    /// [`OracleRecord::check`]).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, String> {
        let record: Self = envelope::parse(
            bytes,
            MAX_RECORD_BYTES,
            ORACLE_FORMAT,
            ORACLE_VERSION.into(),
        )
        .map_err(|error| format!("{error:?}"))?;
        record.check()?;
        Ok(record)
    }

    /// The value checks the schema states and the typed parse cannot make:
    /// hex and SHA-256 strings, the variant and arena-base patterns, the
    /// string enums, and the list bounds (`runs`, `module_words`, `listed`);
    /// and the reader's own bounds, which the schema cannot express: at
    /// most [`MAX_RUN_BYTES`] run bytes per diff, and every run and module
    /// word inside the arena reservation. The comparator checks both
    /// records with it first, so no record it compares can overflow its
    /// arithmetic or grow its work past these bounds.
    pub fn check(&self) -> Result<(), String> {
        if !is_variant(&self.variant) {
            return Err(format!("variant {:?} is malformed", self.variant));
        }
        let sources = &self.sources;
        if let Some(selection) = &sources.selection_sha256 {
            check_sha256("sources.selection_sha256", selection)?;
        }
        for (at, text) in [
            ("sources.freeze_sha256", &sources.freeze_sha256),
            ("sources.manifest_sha256", &sources.manifest_sha256),
            ("sources.toolchain_id", &sources.toolchain_id),
            ("sources.dll_sha256", &sources.dll_sha256),
            ("sources.truth_sha256", &sources.truth_sha256),
            ("sources.inputs_sha256", &sources.inputs_sha256),
            ("harness.child_sha256", &self.harness.child_sha256),
            ("harness.probe_sha256", &self.harness.probe_sha256),
        ] {
            check_sha256(at, text)?;
        }
        if let Some(candidate) = &self.candidate {
            check_sha256("candidate.dll_sha256", &candidate.dll_sha256)?;
            for patch in &candidate.patched {
                check_hex("candidate.patched.hex", &patch.hex)?;
            }
        }
        for base in &self.arena.bases {
            let ok = base.len() == 18
                && base.starts_with("0x")
                && base.bytes().skip(2).all(is_lower_hex);
            if !ok {
                return Err(format!("arena base {base:?} is malformed"));
            }
        }
        for import in &self.imports {
            one_of(
                "imports.image",
                &import.image,
                &["module", "candidate", "candidate_dispatch"],
            )?;
            if let Some(location) = &import.location {
                one_of("imports.location", location, &["system32", "python"])?;
            }
        }
        for module in &self.runtime {
            one_of(
                "runtime.location",
                &module.location,
                &["system32", "python"],
            )?;
            check_sha256("runtime.sha256", &module.sha256)?;
        }
        if let Some(vcruntime) = &self.vcruntime {
            one_of("vcruntime.module", &vcruntime.module, &[VCRUNTIME])?;
            one_of(
                "vcruntime.location",
                &vcruntime.location,
                &["system32", "python"],
            )?;
            check_sha256("vcruntime.sha256", &vcruntime.sha256)?;
        }
        if let Some(baseline) = &self.baseline {
            check_sha256("baseline.sha256", &baseline.sha256)?;
            for state in baseline.objects.iter().chain(&baseline.gaps) {
                check_hex("baseline.hex", &state.hex)?;
            }
        }
        let reserve = self.arena.reserve;
        for case in &self.cases {
            if let Some(result) = &case.result {
                check_result(result, reserve)
                    .map_err(|error| format!("case {}/{}: {error}", case.export, case.case))?;
            }
        }
        Ok(())
    }
}

fn is_lower_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn check_sha256(at: &str, text: &str) -> Result<(), String> {
    if text.len() == 64 && text.bytes().all(is_lower_hex) {
        Ok(())
    } else {
        Err(format!("{at}: not a SHA-256"))
    }
}

fn check_hex(at: &str, text: &str) -> Result<(), String> {
    if text.len().is_multiple_of(2) && text.bytes().all(is_lower_hex) {
        Ok(())
    } else {
        Err(format!("{at}: not lowercase hex bytes"))
    }
}

fn one_of(at: &str, text: &str, allowed: &[&str]) -> Result<(), String> {
    if allowed.contains(&text) {
        Ok(())
    } else {
        Err(format!("{at}: {text:?} is not one of {allowed:?}"))
    }
}

/// `program@recipe`, each part `[a-z0-9][a-z0-9_-]{0,63}` (the schema's
/// pattern).
fn is_variant(text: &str) -> bool {
    let part = |part: &str| {
        let bytes = part.as_bytes();
        bytes.len() <= 64
            && bytes
                .first()
                .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
            && bytes.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    };
    text.split_once('@')
        .is_some_and(|(program, recipe)| part(program) && part(recipe))
}

fn check_value(value: &EventValue) -> Result<(), String> {
    for text in [&value.data, &value.after].into_iter().flatten() {
        check_hex("event data", text)?;
    }
    if let Some(state) = &value.state {
        one_of("event state", state, &["invalid", "freed"])?;
    }
    Ok(())
}

fn check_result(result: &CaseResult, reserve: u64) -> Result<(), String> {
    match &result.ret {
        ReturnValue::Pointer {
            cstr: Some(text), ..
        } => check_hex("return.cstr", text)?,
        ReturnValue::Record { hex } => check_hex("return.hex", hex)?,
        _ => {}
    }
    let memory = &result.memory;
    check_sha256("memory.digest", &memory.digest)?;
    if let Some(digest) = &memory.masked_digest {
        check_sha256("memory.masked_digest", digest)?;
    }
    if memory.runs.len() > MAX_RUNS {
        return Err(format!("more than {MAX_RUNS} runs"));
    }
    let mut listed = 0usize;
    for run in &memory.runs {
        check_hex("memory.runs.hex", &run.hex)?;
        let bytes = run.hex.len() / 2;
        listed = listed.saturating_add(bytes);
        let inside = u64::try_from(bytes)
            .ok()
            .and_then(|bytes| run.offset.checked_add(bytes))
            .is_some_and(|end| end <= reserve);
        if !inside {
            return Err(format!("the run at {:#x} leaves the arena", run.offset));
        }
    }
    if listed > MAX_RUN_BYTES {
        return Err(format!("the runs list more than {MAX_RUN_BYTES} bytes"));
    }
    if memory.module_words.len() > MAX_MODULE_WORDS {
        return Err(format!("more than {MAX_MODULE_WORDS} module words"));
    }
    if memory
        .module_words
        .iter()
        .any(|word| word.checked_add(8).is_none_or(|end| end > reserve))
    {
        return Err("a module word leaves the arena".to_owned());
    }
    for state in result
        .module_data
        .changed
        .iter()
        .chain(&result.module_data.undeclared)
    {
        check_hex("module_data.hex", &state.hex)?;
    }
    let events = &result.events;
    check_sha256("events.digest", &events.digest)?;
    if events.listed.len() > MAX_LISTED_EVENTS {
        return Err(format!("more than {MAX_LISTED_EVENTS} listed events"));
    }
    for event in &events.listed {
        for value in event.args.iter().chain(&event.result) {
            check_value(value)?;
        }
    }
    if let Some(access) = result
        .fault
        .as_ref()
        .and_then(|fault| fault.access.as_deref())
    {
        one_of("fault.access", access, &["read", "write"])?;
    }
    Ok(())
}
