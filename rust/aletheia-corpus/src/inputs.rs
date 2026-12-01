//! Oracle input plans, format `aletheia.inputs` v1 (corpus WP3; ordinary-code
//! corpus design section 4.1).
//!
//! A plan lists, per export of one program, up to [`MAX_CASES`] cases. Each
//! case gives the call's arguments and the memory they point into:
//!
//! ```text
//! { "format": "aletheia.inputs", "version": 1, "program": "<program id>",
//!   "exports": [ { "name": "<export>", "seed": "<16 hex digits>",
//!     "cases": [ { "id": "b000", "class": "boundary" | "deterministic",
//!       "args": [ {"kind": "int", "value": -1},
//!                 {"kind": "pointer", "block": "s", "offset": 0},
//!                 {"kind": "null"}, {"kind": "callback", "id": "cmp"},
//!                 {"kind": "record", "hex": "0100000002000000"},
//!                 {"kind": "record", "hex": "00000000000000000000000000000000",
//!                  "relocs": [ {"at": 0, "target": "s", "offset": 0} ]} ],
//!       "blocks": { "s": {"hex": "68690a00"}, "out": {"fill": {"pattern": "a5", "len": 64}} },
//!       "relocs": [ {"block": "s", "at": 0, "target": "out", "offset": 8} ],
//!       "callbacks": { "cmp": {"kind": "compare_bytes", "width": 4} } } ] } ] }
//! ```
//!
//! - `blocks` are named byte arrays laid out in the arena in document order
//!   ([`Case::layout`]): each starts [`BLOCK_ALIGN`]-aligned after a
//!   [`GUARD_BYTES`] guard gap, and the whole layout fits in [`ARENA_BYTES`].
//! - `relocs` write the 8-byte little-endian absolute address of
//!   `target + offset` into `block` at byte `at` (linked lists, trees,
//!   `z_stream`), after the blocks are placed.
//! - A `record` argument may carry its own `relocs` ([`RecordReloc`]), which
//!   write the address of `target + offset` into the record's bytes at `at`
//!   (an aggregate passed by value that holds pointers, such as musl's
//!   `ENTRY`). Each site is [`POINTER_BYTES`]-aligned, lies inside the
//!   record, and does not overlap another site of the same record; the
//!   target offset is at most the block's length. This form is additive:
//!   a record without `relocs` reads and writes as before.
//! - `callbacks` name built-in harness behaviours ([`CallbackKind`]).
//! - Deterministic cases were expanded once at freeze from a splitmix64 seed
//!   derived from SHA-256 of `program/export` ([`derived_seed`]) and are
//!   stored; nothing is generated when a plan is read or scored. An export
//!   with a deterministic case records that seed, and the reader checks it.
//!
//! The reader is hostile-input safe in the same way as the manifest reader:
//! the file is read through [`MAX_INPUTS_BYTES`], the envelope is checked
//! first, and every list, map, and string has a limit that the
//! deserializer checks before it grows past it, so no count or size in the
//! document can make the reader allocate more than its limit allows.
//! [`InputPlan::from_slice`] then checks the cross-references inside the
//! plan, and [`InputPlan::check_against`] checks the plan against the
//! program's export signatures. Each class of problem has its own
//! [`InputsProblem`] variant and [`InputsError::code`].
//!
//! The plan is authored from source and test-vector knowledge only; nothing
//! in it comes from Aletheia's output.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::envelope::{self, EnvelopeError};
use crate::manifest::{
    MAX_EXPORTS, MAX_PARAMS, MAX_RECORD_BYTES, MAX_TEXT_BYTES, Program, ValueKind, id_well_formed,
};

/// `format` of an input plan.
pub const INPUTS_FORMAT: &str = "aletheia.inputs";
/// The only input-plan version this reader accepts.
pub const INPUTS_VERSION: u32 = 1;
/// Largest input-plan file, in bytes.
pub const MAX_INPUTS_BYTES: u64 = 16 * 1024 * 1024;
/// Most exports one plan covers (the manifest's export limit).
pub const MAX_PLAN_EXPORTS: usize = MAX_EXPORTS;
/// Most cases per export.
pub const MAX_CASES: usize = 256;
/// Most arguments per case (the manifest's parameter limit).
pub const MAX_ARGS: usize = MAX_PARAMS;
/// Most blocks per case.
pub const MAX_BLOCKS: usize = 64;
/// Most relocations per case.
pub const MAX_RELOCS: usize = 256;
/// Width of an address a relocation writes (x64), and the alignment of a
/// record relocation's site.
pub const POINTER_BYTES: u64 = 8;
/// Most relocations in one record argument: as many pointer-aligned sites
/// as the largest record has, so any more would have to overlap.
pub const MAX_RECORD_RELOCS: usize = MAX_RECORD_BYTES as usize / POINTER_BYTES as usize;
/// Most callbacks per case.
pub const MAX_CALLBACKS: usize = 16;
/// Largest block, in bytes.
pub const MAX_BLOCK_BYTES: u32 = 64 * 1024;
/// Longest fill pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 16;
/// Size of the oracle arena every case's blocks are laid out in.
pub const ARENA_BYTES: u64 = 1024 * 1024;
/// Alignment of each block in the arena.
pub const BLOCK_ALIGN: u64 = 64;
/// Guard gap before each block and after the last one.
pub const GUARD_BYTES: u64 = 64;
/// Byte the oracle fills guard gaps with.
pub const GUARD_FILL: u8 = 0xa5;
/// Longest block or callback name, in bytes.
pub const MAX_LOCAL_NAME_BYTES: usize = 64;
/// Longest name of any kind the reader accepts (export names may be as long
/// as the manifest allows).
pub const MAX_NAME_BYTES: usize = 256;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an input plan was refused: the file it came from and the problem.
#[derive(Debug, Error)]
#[error("{}: {problem}", path.display())]
pub struct InputsError {
    pub path: PathBuf,
    pub problem: InputsProblem,
}

impl InputsError {
    /// A stable code naming the problem's variant, for diagnostics and tests.
    pub fn code(&self) -> &'static str {
        self.problem.code()
    }

    fn new(path: &Path, problem: InputsProblem) -> Self {
        Self {
            path: path.to_path_buf(),
            problem,
        }
    }

    fn from_envelope(path: &Path, error: EnvelopeError) -> Self {
        let problem = match error {
            EnvelopeError::Io(source) => InputsProblem::Io { source },
            EnvelopeError::TooLarge => InputsProblem::TooLarge {
                limit: MAX_INPUTS_BYTES,
            },
            EnvelopeError::Syntax(message) => InputsProblem::Syntax { message },
            EnvelopeError::NotAnObject => InputsProblem::NotAnObject,
            EnvelopeError::WrongFormat(found) => InputsProblem::WrongFormat { found },
            EnvelopeError::WrongVersion(found) => InputsProblem::WrongVersion { found },
            EnvelopeError::UnknownField(field) => InputsProblem::UnknownField { field },
            EnvelopeError::Invalid(message) => match Limit::decode(&message) {
                Some(limit) if limit.counts_items() => InputsProblem::TooMany {
                    what: limit.what(),
                    limit: limit.limit(),
                },
                Some(limit) => InputsProblem::TooLong {
                    what: limit.what(),
                    limit: limit.limit(),
                },
                None => InputsProblem::Invalid { message },
            },
        };
        Self::new(path, problem)
    }
}

/// One class of input-plan problem. `at` names the case as `export/case`
/// (or the export alone).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InputsProblem {
    #[error("cannot read: {source}")]
    Io {
        #[source]
        source: io::Error,
    },
    #[error("larger than the {limit}-byte input-plan limit")]
    TooLarge { limit: u64 },
    #[error("invalid JSON: {message}")]
    Syntax { message: String },
    #[error("the top level is not a JSON object")]
    NotAnObject,
    #[error("format is {}, expected {INPUTS_FORMAT:?}", found.as_deref().unwrap_or("missing"))]
    WrongFormat { found: Option<String> },
    #[error("version is {}, expected {INPUTS_VERSION}", found.as_deref().unwrap_or("missing"))]
    WrongVersion { found: Option<String> },
    #[error("unknown field {field:?}")]
    UnknownField { field: String },
    #[error("{message}")]
    Invalid { message: String },
    #[error("more than {limit} {what}")]
    TooMany { what: &'static str, limit: usize },
    #[error("more than {limit} {what}")]
    TooLong { what: &'static str, limit: usize },
    #[error("invalid {what} name {value:?}")]
    InvalidName { what: &'static str, value: String },
    #[error("duplicate {what} {value:?}")]
    DuplicateName { what: &'static str, value: String },
    #[error("{at}: {what} is not lowercase hex with two digits per byte")]
    InvalidHex { at: String, what: &'static str },
    #[error("{at}: {field}: {reason}")]
    InvalidValue {
        at: String,
        field: &'static str,
        reason: &'static str,
    },
    #[error("{at}: argument {index} is outside the 64-bit integer range")]
    IntOutOfRange { at: String, index: usize },
    #[error("{at}: no block {name:?}")]
    UnknownBlock { at: String, name: String },
    #[error("{at}: no callback {name:?}")]
    UnknownCallback { at: String, name: String },
    #[error("{at}: {what} is outside its block")]
    OutOfBounds { at: String, what: &'static str },
    #[error("{at}: relocations overlap in block {block:?}")]
    RelocOverlap { at: String, block: String },
    #[error("{at}: argument {index}: a record relocation site is not {POINTER_BYTES}-byte aligned")]
    RelocMisaligned { at: String, index: usize },
    #[error("{at}: argument {index}: record relocations overlap")]
    RecordRelocOverlap { at: String, index: usize },
    #[error("{at}: the blocks need {bytes} arena bytes, more than {ARENA_BYTES}")]
    ArenaOverflow { at: String, bytes: u64 },
    #[error("{at}: callback {name:?}: {reason}")]
    InvalidCallback {
        at: String,
        name: String,
        reason: &'static str,
    },
    #[error("{export}: deterministic cases need the derived seed")]
    MissingSeed { export: String },
    #[error("{export}: seed is not the derived seed {expected}")]
    WrongSeed { export: String, expected: String },
    #[error("plan is for program {plan:?}, not {program:?}")]
    ProgramMismatch { plan: String, program: String },
    #[error("{export}: the program has no such export")]
    UnknownExport { export: String },
    #[error("{export}: the export is not marked for the oracle")]
    NotAnOracleExport { export: String },
    #[error("{at}: {found} arguments for {expected} parameters")]
    ArgCount {
        at: String,
        expected: usize,
        found: usize,
    },
    #[error("{at}: argument {index}: {reason}")]
    ArgMismatch {
        at: String,
        index: usize,
        reason: &'static str,
    },
}

impl InputsProblem {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::TooLarge { .. } => "too_large",
            Self::Syntax { .. } => "syntax",
            Self::NotAnObject => "not_an_object",
            Self::WrongFormat { .. } => "wrong_format",
            Self::WrongVersion { .. } => "wrong_version",
            Self::UnknownField { .. } => "unknown_field",
            Self::Invalid { .. } => "invalid",
            Self::TooMany { .. } => "too_many",
            Self::TooLong { .. } => "too_long",
            Self::InvalidName { .. } => "invalid_name",
            Self::DuplicateName { .. } => "duplicate_name",
            Self::InvalidHex { .. } => "invalid_hex",
            Self::InvalidValue { .. } => "invalid_value",
            Self::IntOutOfRange { .. } => "int_out_of_range",
            Self::UnknownBlock { .. } => "unknown_block",
            Self::UnknownCallback { .. } => "unknown_callback",
            Self::OutOfBounds { .. } => "out_of_bounds",
            Self::RelocOverlap { .. } => "reloc_overlap",
            Self::RelocMisaligned { .. } => "reloc_misaligned",
            Self::RecordRelocOverlap { .. } => "record_reloc_overlap",
            Self::ArenaOverflow { .. } => "arena_overflow",
            Self::InvalidCallback { .. } => "invalid_callback",
            Self::MissingSeed { .. } => "missing_seed",
            Self::WrongSeed { .. } => "wrong_seed",
            Self::ProgramMismatch { .. } => "program_mismatch",
            Self::UnknownExport { .. } => "unknown_export",
            Self::NotAnOracleExport { .. } => "not_an_oracle_export",
            Self::ArgCount { .. } => "arg_count",
            Self::ArgMismatch { .. } => "arg_mismatch",
        }
    }
}

// ---------------------------------------------------------------------------
// Limits enforced while deserializing
// ---------------------------------------------------------------------------

/// A count or length the deserializer refuses to grow past. The refusal is a
/// serde error whose message starts with [`LIMIT_MARK`] and the limit's
/// index, which [`InputsError::from_envelope`] turns back into a typed
/// problem. Only this module produces messages with that prefix: serde's
/// own messages start with fixed words ("invalid type", "unknown field").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    Exports,
    Cases,
    Args,
    Blocks,
    Relocs,
    Callbacks,
    Name,
    BlockHex,
    RecordHex,
    Pattern,
    Notes,
    RecordRelocs,
}

const LIMIT_MARK: &str = "aletheia.inputs limit #";

impl Limit {
    const ALL: [Self; 12] = [
        Self::Exports,
        Self::Cases,
        Self::Args,
        Self::Blocks,
        Self::Relocs,
        Self::Callbacks,
        Self::Name,
        Self::BlockHex,
        Self::RecordHex,
        Self::Pattern,
        Self::Notes,
        Self::RecordRelocs,
    ];

    fn what(self) -> &'static str {
        match self {
            Self::Exports => "exports",
            Self::Cases => "cases in one export",
            Self::Args => "arguments in one case",
            Self::Blocks => "blocks in one case",
            Self::Relocs => "relocations in one case",
            Self::Callbacks => "callbacks in one case",
            Self::Name => "bytes in a name",
            Self::BlockHex => "hex digits in a block",
            Self::RecordHex => "hex digits in a record",
            Self::Pattern => "hex digits in a fill pattern",
            Self::Notes => "bytes of notes",
            Self::RecordRelocs => "relocations in one record",
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Exports => MAX_PLAN_EXPORTS,
            Self::Cases => MAX_CASES,
            Self::Args => MAX_ARGS,
            Self::Blocks => MAX_BLOCKS,
            Self::Relocs => MAX_RELOCS,
            Self::Callbacks => MAX_CALLBACKS,
            Self::Name => MAX_NAME_BYTES,
            Self::BlockHex => 2 * MAX_BLOCK_BYTES as usize,
            Self::RecordHex => 2 * MAX_RECORD_BYTES as usize,
            Self::Pattern => 2 * MAX_PATTERN_BYTES,
            Self::Notes => MAX_TEXT_BYTES,
            Self::RecordRelocs => MAX_RECORD_RELOCS,
        }
    }

    fn counts_items(self) -> bool {
        matches!(
            self,
            Self::Exports
                | Self::Cases
                | Self::Args
                | Self::Blocks
                | Self::Relocs
                | Self::Callbacks
                | Self::RecordRelocs
        )
    }

    fn error<E: de::Error>(self) -> E {
        let index = Self::ALL
            .iter()
            .position(|limit| *limit == self)
            .unwrap_or(0);
        E::custom(format_args!("{LIMIT_MARK}{index}"))
    }

    fn decode(message: &str) -> Option<Self> {
        let rest = message.strip_prefix(LIMIT_MARK)?;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let index: usize = rest[..digits].parse().ok()?;
        Self::ALL.get(index).copied()
    }
}

/// Deserializes a list, refusing it once it would pass `limit`.
struct BoundedSeq<T> {
    limit: Limit,
    item: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedSeq<T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            if items.len() == self.limit.limit() {
                return Err(self.limit.error());
            }
            items.push(item);
        }
        Ok(items)
    }
}

fn bounded_seq<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
    limit: Limit,
) -> Result<Vec<T>, D::Error> {
    deserializer.deserialize_seq(BoundedSeq {
        limit,
        item: PhantomData,
    })
}

fn de_exports<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<ExportPlan>, D::Error> {
    bounded_seq(deserializer, Limit::Exports)
}

fn de_cases<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Case>, D::Error> {
    bounded_seq(deserializer, Limit::Cases)
}

fn de_args<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Arg>, D::Error> {
    bounded_seq(deserializer, Limit::Args)
}

fn de_relocs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Reloc>, D::Error> {
    bounded_seq(deserializer, Limit::Relocs)
}

fn de_opt_record_relocs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<RecordReloc>>, D::Error> {
    bounded_seq(deserializer, Limit::RecordRelocs).map(Some)
}

/// Deserializes a string, checking its length before copying it.
struct BoundedStr(Limit);

impl Visitor<'_> for BoundedStr {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
        if value.len() > self.0.limit() {
            return Err(self.0.error());
        }
        Ok(value.to_owned())
    }
}

fn bounded_str<'de, D: Deserializer<'de>>(
    deserializer: D,
    limit: Limit,
) -> Result<String, D::Error> {
    deserializer.deserialize_str(BoundedStr(limit))
}

fn de_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    bounded_str(deserializer, Limit::Name)
}

fn de_opt_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    bounded_str(deserializer, Limit::Name).map(Some)
}

fn de_opt_notes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    bounded_str(deserializer, Limit::Notes).map(Some)
}

fn de_block_hex<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    bounded_str(deserializer, Limit::BlockHex)
}

fn de_opt_record_hex<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    bounded_str(deserializer, Limit::RecordHex).map(Some)
}

fn de_pattern<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    bounded_str(deserializer, Limit::Pattern)
}

// ---------------------------------------------------------------------------
// Named maps
// ---------------------------------------------------------------------------

/// A JSON object read as an ordered list of `(name, value)` entries, so the
/// document order of blocks (their arena order) is kept. Repeated names are
/// kept too, and [`InputPlan::from_slice`] refuses them as a typed problem,
/// where a map type would silently keep only the last one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named<T>(Vec<(String, T)>);

impl<T> Named<T> {
    /// The entries in document order.
    pub fn entries(&self) -> &[(String, T)] {
        &self.0
    }

    /// The first entry called `name`.
    pub fn get(&self, name: &str) -> Option<&T> {
        self.0
            .iter()
            .find(|(entry, _)| entry == name)
            .map(|(_, value)| value)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<T> Default for Named<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> From<Vec<(String, T)>> for Named<T> {
    fn from(entries: Vec<(String, T)>) -> Self {
        Self(entries)
    }
}

impl<T: Serialize> Serialize for Named<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in &self.0 {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

/// The per-case limit on a kind of named entry.
trait NamedItem {
    const LIMIT: Limit;
}

impl NamedItem for Block {
    const LIMIT: Limit = Limit::Blocks;
}

impl NamedItem for Callback {
    const LIMIT: Limit = Limit::Callbacks;
}

/// A map key, length-checked before it is copied.
struct NameKey(String);

impl<'de> Deserialize<'de> for NameKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        de_name(deserializer).map(Self)
    }
}

struct NamedVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de> + NamedItem> Visitor<'de> for NamedVisitor<T> {
    type Value = Named<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object of named entries")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Named<T>, A::Error> {
        let mut entries = Vec::new();
        while let Some(NameKey(name)) = map.next_key()? {
            if entries.len() == T::LIMIT.limit() {
                return Err(T::LIMIT.error());
            }
            entries.push((name, map.next_value()?));
        }
        Ok(Named(entries))
    }
}

impl<'de, T: Deserialize<'de> + NamedItem> Deserialize<'de> for Named<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(NamedVisitor(PhantomData))
    }
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/// How a case was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseClass {
    /// Hand-chosen edge values (design section 4.1 boundary sets).
    Boundary,
    /// Expanded at freeze from the export's derived seed, then stored.
    Deterministic,
}

/// One argument of a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", try_from = "RawArg")]
pub enum Arg {
    /// An integer, written as a JSON integer from -2^63 to 2^64 - 1. Against
    /// a signature it must fit the parameter's width and signedness.
    Int { value: i128 },
    /// The arena address of `block` plus `offset` (at most the block's
    /// length, so a one-past-the-end pointer is allowed).
    Pointer { block: String, offset: u32 },
    /// A null pointer or null function pointer.
    Null,
    /// The address of the harness callback `id` of this case.
    Callback { id: String },
    /// A by-value record's bytes, lowercase hex, with the addresses its
    /// `relocs` write into those bytes once the blocks are placed (none for
    /// a record of plain data; the field is then omitted).
    Record {
        hex: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        relocs: Vec<RecordReloc>,
    },
}

/// Writes the absolute address of `target + offset` into a record
/// argument's own bytes at `at`, as [`POINTER_BYTES`] little-endian bytes.
/// `at` is a multiple of [`POINTER_BYTES`] with the whole address inside
/// the record, sites of one record do not overlap, and `offset` is at most
/// the target block's length (one past the end is allowed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordReloc {
    pub at: u32,
    #[serde(deserialize_with = "de_name")]
    pub target: String,
    pub offset: u32,
}

/// The wire form of [`Arg`]: every field optional, so the argument kind can
/// be checked against the fields given without buffering the object.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArg {
    kind: ArgKind,
    #[serde(default)]
    value: Option<i128>,
    #[serde(default, deserialize_with = "de_opt_name")]
    block: Option<String>,
    #[serde(default)]
    offset: Option<u32>,
    #[serde(default, deserialize_with = "de_opt_name")]
    id: Option<String>,
    #[serde(default, deserialize_with = "de_opt_record_hex")]
    hex: Option<String>,
    #[serde(default, deserialize_with = "de_opt_record_relocs")]
    relocs: Option<Vec<RecordReloc>>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ArgKind {
    Int,
    Pointer,
    Null,
    Callback,
    Record,
}

impl TryFrom<RawArg> for Arg {
    type Error = &'static str;

    fn try_from(raw: RawArg) -> Result<Self, Self::Error> {
        let RawArg {
            kind,
            value,
            block,
            offset,
            id,
            hex,
            relocs,
        } = raw;
        match (kind, value, block, offset, id, hex, relocs) {
            (ArgKind::Int, Some(value), None, None, None, None, None) => Ok(Self::Int { value }),
            (ArgKind::Pointer, None, Some(block), Some(offset), None, None, None) => {
                Ok(Self::Pointer { block, offset })
            }
            (ArgKind::Null, None, None, None, None, None, None) => Ok(Self::Null),
            (ArgKind::Callback, None, None, None, Some(id), None, None) => {
                Ok(Self::Callback { id })
            }
            (ArgKind::Record, None, None, None, None, Some(hex), relocs) => Ok(Self::Record {
                hex,
                relocs: relocs.unwrap_or_default(),
            }),
            (ArgKind::Int, ..) => Err("an int argument takes exactly `value`"),
            (ArgKind::Pointer, ..) => Err("a pointer argument takes exactly `block` and `offset`"),
            (ArgKind::Null, ..) => Err("a null argument takes no other field"),
            (ArgKind::Callback, ..) => Err("a callback argument takes exactly `id`"),
            (ArgKind::Record, ..) => Err("a record argument takes `hex` and optionally `relocs`"),
        }
    }
}

/// Initial bytes of a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Block {
    /// The bytes, lowercase hex (`{"hex": "6869"}`; may be empty).
    Hex(#[serde(deserialize_with = "de_block_hex")] String),
    /// `len` bytes of `pattern` repeated (out-buffers).
    Fill(Fill),
}

/// A repeated byte pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fill {
    /// 1 to [`MAX_PATTERN_BYTES`] bytes, lowercase hex.
    #[serde(deserialize_with = "de_pattern")]
    pub pattern: String,
    /// Block length, 0 to [`MAX_BLOCK_BYTES`].
    pub len: u32,
}

impl Block {
    /// The block's length in bytes, as written (not checked).
    pub fn len(&self) -> u64 {
        match self {
            Self::Hex(hex) => (hex.len() / 2) as u64,
            Self::Fill(fill) => u64::from(fill.len),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The block's bytes, or `None` when the block is not valid (longer than
    /// [`MAX_BLOCK_BYTES`] or not lowercase hex). The length is checked
    /// before anything is allocated.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if self.len() > u64::from(MAX_BLOCK_BYTES) {
            return None;
        }
        match self {
            Self::Hex(hex) => decode_hex(hex),
            Self::Fill(fill) => {
                let pattern = decode_hex(&fill.pattern)?;
                if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
                    return None;
                }
                Some(
                    pattern
                        .iter()
                        .copied()
                        .cycle()
                        .take(fill.len as usize)
                        .collect(),
                )
            }
        }
    }
}

/// Writes the absolute address of `target + offset` into `block` at `at`,
/// as 8 little-endian bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reloc {
    #[serde(deserialize_with = "de_name")]
    pub block: String,
    pub at: u32,
    #[serde(deserialize_with = "de_name")]
    pub target: String,
    pub offset: u32,
}

/// Built-in harness callback behaviours (design section 4.3). Both oracle
/// children implement them identically and log every call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallbackKind {
    /// Compares two pointed-to `u32` values (`qsort`, `bsearch`).
    CompareU32,
    /// Compares `width` bytes at two pointers, as `memcmp` would.
    CompareBytes,
    /// Logs its arguments and returns `returns` (default 0): visitors and
    /// handlers.
    Record,
    /// An allocator from the arena (zlib `zalloc`).
    ArenaAlloc,
    /// The matching release (zlib `zfree`).
    ArenaFree,
    /// Hands out the bytes of `block` in order (zlib `in`, inih's reader).
    Reader,
}

/// One harness callback of a case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Callback {
    pub kind: CallbackKind,
    /// Element width in bytes; `compare_bytes` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Return value; `record` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<i64>,
    /// Source block; `reader` only.
    #[serde(
        default,
        deserialize_with = "de_opt_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub block: Option<String>,
}

/// One call of an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Unique within the export: a corpus id (`a-z`, `0-9`, `_`, `-`).
    #[serde(deserialize_with = "de_name")]
    pub id: String,
    pub class: CaseClass,
    #[serde(deserialize_with = "de_args")]
    pub args: Vec<Arg>,
    #[serde(default, skip_serializing_if = "Named::is_empty")]
    pub blocks: Named<Block>,
    #[serde(
        default,
        deserialize_with = "de_relocs",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub relocs: Vec<Reloc>,
    #[serde(default, skip_serializing_if = "Named::is_empty")]
    pub callbacks: Named<Callback>,
}

impl Case {
    /// Arena offset of each block, in document order, and the arena bytes
    /// the layout uses: the first block starts after a guard gap, each block
    /// starts [`BLOCK_ALIGN`]-aligned, and a guard gap follows each block.
    pub fn layout(&self) -> (Vec<u64>, u64) {
        let mut offsets = Vec::with_capacity(self.blocks.len().min(MAX_BLOCKS));
        let mut cursor = GUARD_BYTES;
        for (_, block) in self.blocks.entries() {
            let start = cursor.div_ceil(BLOCK_ALIGN).saturating_mul(BLOCK_ALIGN);
            offsets.push(start);
            cursor = start
                .saturating_add(block.len())
                .saturating_add(GUARD_BYTES);
        }
        (offsets, cursor)
    }
}

/// The cases of one export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPlan {
    #[serde(deserialize_with = "de_name")]
    pub name: String,
    /// [`derived_seed`] as 16 lowercase hex digits; required when any case
    /// is deterministic.
    #[serde(
        default,
        deserialize_with = "de_opt_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub seed: Option<String>,
    #[serde(deserialize_with = "de_cases")]
    pub cases: Vec<Case>,
}

/// `test-corpus/programs/<id>/inputs.json` (format `aletheia.inputs` v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputPlan {
    pub format: String,
    pub version: u32,
    /// The program id this plan is for.
    #[serde(deserialize_with = "de_name")]
    pub program: String,
    #[serde(deserialize_with = "de_exports")]
    pub exports: Vec<ExportPlan>,
    #[serde(
        default,
        deserialize_with = "de_opt_notes",
        skip_serializing_if = "Option::is_none"
    )]
    pub notes: Option<String>,
}

/// The splitmix64 seed of an export's deterministic cases: the first eight
/// bytes, big-endian, of SHA-256 over `program/export`, so its 16-digit hex
/// form is the first 16 digits of that hash.
pub fn derived_seed(program: &str, export: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(program.as_bytes());
    hasher.update(b"/");
    hasher.update(export.as_bytes());
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

impl InputPlan {
    /// Reads and checks an input plan.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, InputsError> {
        let path = path.as_ref();
        let bytes = envelope::read_bounded(path, MAX_INPUTS_BYTES)
            .map_err(|error| InputsError::from_envelope(path, error))?;
        Self::from_slice(&bytes, path)
    }

    /// Parses an input plan and checks everything that does not need the
    /// program: names, hex, references between args, blocks, relocations,
    /// and callbacks, the arena layout, and seeds. `origin` names it in
    /// errors.
    pub fn from_slice(bytes: &[u8], origin: &Path) -> Result<Self, InputsError> {
        let plan: Self = envelope::parse(
            bytes,
            MAX_INPUTS_BYTES,
            INPUTS_FORMAT,
            INPUTS_VERSION.into(),
        )
        .map_err(|error| InputsError::from_envelope(origin, error))?;
        plan.validate()
            .map_err(|problem| InputsError::new(origin, problem))?;
        Ok(plan)
    }

    /// Checks the plan against the program it is for: the program id, that
    /// each planned export exists and is marked for the oracle, and that
    /// every case's arguments match the export's parameters in number and
    /// kind (integers within the declared width, buffers long enough, record
    /// sizes exact). `origin` names the plan in errors.
    pub fn check_against(&self, program: &Program, origin: &Path) -> Result<(), InputsError> {
        self.check_program(program)
            .map_err(|problem| InputsError::new(origin, problem))
    }

    fn validate(&self) -> Result<(), InputsProblem> {
        check_limits(&self.exports, Limit::Exports)?;
        if !id_well_formed(&self.program) {
            return Err(InputsProblem::InvalidName {
                what: "program",
                value: self.program.clone(),
            });
        }
        if let Some(notes) = &self.notes {
            check_len(notes.len(), Limit::Notes)?;
        }
        if self.exports.is_empty() {
            return Err(InputsProblem::InvalidValue {
                at: self.program.clone(),
                field: "exports",
                reason: "a plan needs at least one export",
            });
        }
        let mut names = BTreeSet::new();
        for export in &self.exports {
            if !symbol_well_formed(&export.name, MAX_NAME_BYTES) {
                return Err(InputsProblem::InvalidName {
                    what: "export",
                    value: export.name.clone(),
                });
            }
            if !names.insert(export.name.as_str()) {
                return Err(InputsProblem::DuplicateName {
                    what: "export",
                    value: export.name.clone(),
                });
            }
            self.validate_export(export)?;
        }
        Ok(())
    }

    fn validate_export(&self, export: &ExportPlan) -> Result<(), InputsProblem> {
        check_limits(&export.cases, Limit::Cases)?;
        if export.cases.is_empty() {
            return Err(InputsProblem::InvalidValue {
                at: export.name.clone(),
                field: "cases",
                reason: "an export needs at least one case",
            });
        }
        let expected = format!("{:016x}", derived_seed(&self.program, &export.name));
        match &export.seed {
            Some(seed) if *seed != expected => {
                return Err(InputsProblem::WrongSeed {
                    export: export.name.clone(),
                    expected,
                });
            }
            None if export
                .cases
                .iter()
                .any(|case| case.class == CaseClass::Deterministic) =>
            {
                return Err(InputsProblem::MissingSeed {
                    export: export.name.clone(),
                });
            }
            _ => {}
        }
        let mut ids = BTreeSet::new();
        for case in &export.cases {
            if !id_well_formed(&case.id) {
                return Err(InputsProblem::InvalidName {
                    what: "case",
                    value: case.id.clone(),
                });
            }
            if !ids.insert(case.id.as_str()) {
                return Err(InputsProblem::DuplicateName {
                    what: "case",
                    value: case.id.clone(),
                });
            }
            validate_case(&format!("{}/{}", export.name, case.id), case)?;
        }
        Ok(())
    }

    fn check_program(&self, program: &Program) -> Result<(), InputsProblem> {
        if self.program != program.id {
            return Err(InputsProblem::ProgramMismatch {
                plan: self.program.clone(),
                program: program.id.clone(),
            });
        }
        for plan in &self.exports {
            let Some(export) = program
                .exports
                .iter()
                .find(|export| export.name == plan.name)
            else {
                return Err(InputsProblem::UnknownExport {
                    export: plan.name.clone(),
                });
            };
            if !export.oracle {
                return Err(InputsProblem::NotAnOracleExport {
                    export: plan.name.clone(),
                });
            }
            let params = &export.signature.params;
            for case in &plan.cases {
                let at = format!("{}/{}", plan.name, case.id);
                if case.args.len() != params.len() {
                    return Err(InputsProblem::ArgCount {
                        at,
                        expected: params.len(),
                        found: case.args.len(),
                    });
                }
                for (index, (arg, param)) in case.args.iter().zip(params).enumerate() {
                    check_arg(case, arg, param).map_err(|failure| match failure {
                        ArgFailure::Range => InputsProblem::IntOutOfRange {
                            at: at.clone(),
                            index,
                        },
                        ArgFailure::Mismatch(reason) => InputsProblem::ArgMismatch {
                            at: at.clone(),
                            index,
                            reason,
                        },
                    })?;
                }
            }
        }
        Ok(())
    }
}

/// Re-checks a list limit for plans built in code rather than read.
fn check_limits<T>(items: &[T], limit: Limit) -> Result<(), InputsProblem> {
    if items.len() > limit.limit() {
        return Err(InputsProblem::TooMany {
            what: limit.what(),
            limit: limit.limit(),
        });
    }
    Ok(())
}

/// Re-checks a length limit for plans built in code rather than read.
fn check_len(len: usize, limit: Limit) -> Result<(), InputsProblem> {
    if len > limit.limit() {
        return Err(InputsProblem::TooLong {
            what: limit.what(),
            limit: limit.limit(),
        });
    }
    Ok(())
}

fn validate_case(at: &str, case: &Case) -> Result<(), InputsProblem> {
    let at_owned = || at.to_owned();
    check_limits(&case.args, Limit::Args)?;
    check_limits(case.blocks.entries(), Limit::Blocks)?;
    check_limits(&case.relocs, Limit::Relocs)?;
    check_limits(case.callbacks.entries(), Limit::Callbacks)?;

    let mut names = BTreeSet::new();
    for (name, block) in case.blocks.entries() {
        check_local_name("block", name, &mut names)?;
        match block {
            Block::Hex(hex) => {
                check_len(hex.len(), Limit::BlockHex)?;
                if !hex_well_formed(hex) {
                    return Err(InputsProblem::InvalidHex {
                        at: at_owned(),
                        what: "block",
                    });
                }
            }
            Block::Fill(fill) => {
                check_len(fill.pattern.len(), Limit::Pattern)?;
                if fill.pattern.is_empty() || !hex_well_formed(&fill.pattern) {
                    return Err(InputsProblem::InvalidHex {
                        at: at_owned(),
                        what: "fill pattern",
                    });
                }
                if fill.len > MAX_BLOCK_BYTES {
                    return Err(InputsProblem::InvalidValue {
                        at: at_owned(),
                        field: "blocks[].fill.len",
                        reason: "longer than 65536 bytes",
                    });
                }
            }
        }
    }
    let (_, arena) = case.layout();
    if arena > ARENA_BYTES {
        return Err(InputsProblem::ArenaOverflow {
            at: at_owned(),
            bytes: arena,
        });
    }
    let block_len = |name: &str| {
        case.blocks
            .get(name)
            .map(Block::len)
            .ok_or_else(|| InputsProblem::UnknownBlock {
                at: at_owned(),
                name: name.to_owned(),
            })
    };

    let mut callbacks = BTreeSet::new();
    for (name, callback) in case.callbacks.entries() {
        check_local_name("callback", name, &mut callbacks)?;
        let invalid = |reason| InputsProblem::InvalidCallback {
            at: at_owned(),
            name: name.clone(),
            reason,
        };
        let kind = callback.kind;
        if callback.width.is_some() != (kind == CallbackKind::CompareBytes) {
            return Err(invalid("`width` is given exactly for compare_bytes"));
        }
        if callback.returns.is_some() && kind != CallbackKind::Record {
            return Err(invalid("`returns` is valid only for record"));
        }
        if callback.block.is_some() != (kind == CallbackKind::Reader) {
            return Err(invalid("`block` is given exactly for reader"));
        }
        if let Some(width) = callback.width
            && (width == 0 || width > MAX_BLOCK_BYTES)
        {
            return Err(invalid("`width` must be 1 to 65536 bytes"));
        }
        if let Some(block) = &callback.block {
            block_len(block)?;
        }
    }

    for (index, arg) in case.args.iter().enumerate() {
        match arg {
            Arg::Int { value } => {
                if *value < i128::from(i64::MIN) || *value > i128::from(u64::MAX) {
                    return Err(InputsProblem::IntOutOfRange {
                        at: at_owned(),
                        index,
                    });
                }
            }
            Arg::Pointer { block, offset } => {
                if u64::from(*offset) > block_len(block)? {
                    return Err(InputsProblem::OutOfBounds {
                        at: at_owned(),
                        what: "pointer offset",
                    });
                }
            }
            Arg::Null => {}
            Arg::Callback { id } => {
                if case.callbacks.get(id).is_none() {
                    return Err(InputsProblem::UnknownCallback {
                        at: at_owned(),
                        name: id.clone(),
                    });
                }
            }
            Arg::Record { hex, relocs } => {
                check_len(hex.len(), Limit::RecordHex)?;
                if hex.is_empty() || !hex_well_formed(hex) {
                    return Err(InputsProblem::InvalidHex {
                        at: at_owned(),
                        what: "record",
                    });
                }
                let record_len = (hex.len() / 2) as u64;
                validate_record_relocs(at, index, record_len, relocs, &block_len)?;
            }
        }
    }

    // Relocation sites, per block, sorted to find overlaps; bounded by
    // MAX_RELOCS entries.
    let mut sites: Vec<(&str, u64)> = Vec::with_capacity(case.relocs.len().min(MAX_RELOCS));
    for reloc in &case.relocs {
        let len = block_len(&reloc.block)?;
        let target = block_len(&reloc.target)?;
        if u64::from(reloc.at) + 8 > len {
            return Err(InputsProblem::OutOfBounds {
                at: at_owned(),
                what: "relocation site",
            });
        }
        if u64::from(reloc.offset) > target {
            return Err(InputsProblem::OutOfBounds {
                at: at_owned(),
                what: "relocation target offset",
            });
        }
        sites.push((reloc.block.as_str(), u64::from(reloc.at)));
    }
    sites.sort_unstable();
    for pair in sites.windows(2) {
        if pair[0].0 == pair[1].0 && pair[0].1 + 8 > pair[1].1 {
            return Err(InputsProblem::RelocOverlap {
                at: at_owned(),
                block: pair[0].0.to_owned(),
            });
        }
    }
    Ok(())
}

/// Checks the relocations of record argument `index` (`record_len` bytes):
/// each target block exists and its offset is at most the block's length,
/// each site is pointer-aligned with its whole address inside the record,
/// and no two sites overlap. `block_len` resolves a block name.
fn validate_record_relocs(
    at: &str,
    index: usize,
    record_len: u64,
    relocs: &[RecordReloc],
    block_len: &dyn Fn(&str) -> Result<u64, InputsProblem>,
) -> Result<(), InputsProblem> {
    check_limits(relocs, Limit::RecordRelocs)?;
    let mut sites: Vec<u64> = Vec::with_capacity(relocs.len().min(MAX_RECORD_RELOCS));
    for reloc in relocs {
        let target = block_len(&reloc.target)?;
        let site = u64::from(reloc.at);
        if !site.is_multiple_of(POINTER_BYTES) {
            return Err(InputsProblem::RelocMisaligned {
                at: at.to_owned(),
                index,
            });
        }
        if site + POINTER_BYTES > record_len {
            return Err(InputsProblem::OutOfBounds {
                at: at.to_owned(),
                what: "record relocation site",
            });
        }
        if u64::from(reloc.offset) > target {
            return Err(InputsProblem::OutOfBounds {
                at: at.to_owned(),
                what: "record relocation target offset",
            });
        }
        sites.push(site);
    }
    sites.sort_unstable();
    if sites
        .windows(2)
        .any(|pair| pair[0] + POINTER_BYTES > pair[1])
    {
        return Err(InputsProblem::RecordRelocOverlap {
            at: at.to_owned(),
            index,
        });
    }
    Ok(())
}

fn check_local_name<'a>(
    what: &'static str,
    name: &'a str,
    seen: &mut BTreeSet<&'a str>,
) -> Result<(), InputsProblem> {
    if !symbol_well_formed(name, MAX_LOCAL_NAME_BYTES) {
        return Err(InputsProblem::InvalidName {
            what,
            value: name.to_owned(),
        });
    }
    if !seen.insert(name) {
        return Err(InputsProblem::DuplicateName {
            what,
            value: name.to_owned(),
        });
    }
    Ok(())
}

/// Why one argument does not fit its parameter.
enum ArgFailure {
    Range,
    Mismatch(&'static str),
}

fn check_arg(case: &Case, arg: &Arg, param: &ValueKind) -> Result<(), ArgFailure> {
    use ArgFailure::Mismatch;
    match (*param, arg) {
        (ValueKind::Int { bits, signed }, Arg::Int { value }) => {
            let bits = u32::from(bits);
            if !(1..=64).contains(&bits) {
                return Err(Mismatch("integer width must be 1 to 64 bits"));
            }
            let (low, high) = if signed {
                (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
            } else {
                (0, (1i128 << bits) - 1)
            };
            if *value < low || *value > high {
                return Err(ArgFailure::Range);
            }
            Ok(())
        }
        (ValueKind::Int { .. }, _) => Err(Mismatch("an int parameter takes an int argument")),
        (ValueKind::Buffer { bytes }, Arg::Pointer { block, offset }) => {
            let len = case.blocks.get(block).map_or(0, Block::len);
            if len.saturating_sub(u64::from(*offset)) < u64::from(bytes) {
                return Err(Mismatch(
                    "the block is shorter than the buffer parameter after the pointer",
                ));
            }
            Ok(())
        }
        (ValueKind::Buffer { .. }, _) => {
            Err(Mismatch("a buffer parameter takes a pointer argument"))
        }
        (ValueKind::Pointer {}, Arg::Pointer { .. } | Arg::Null) => Ok(()),
        (ValueKind::Pointer {}, _) => Err(Mismatch(
            "a pointer parameter takes a pointer or null argument",
        )),
        (ValueKind::Callback {}, Arg::Callback { .. } | Arg::Null) => Ok(()),
        (ValueKind::Callback {}, _) => Err(Mismatch(
            "a callback parameter takes a callback or null argument",
        )),
        (ValueKind::Record { bytes }, Arg::Record { hex, .. }) => {
            if hex.len() as u64 != 2 * u64::from(bytes) {
                return Err(Mismatch("the record's length differs from the parameter's"));
            }
            Ok(())
        }
        (ValueKind::Record { .. }, _) => {
            Err(Mismatch("a record parameter takes a record argument"))
        }
        (ValueKind::Xmm { .. }, _) => Err(Mismatch(
            "XMM parameters have no input-plan argument form in v1",
        )),
        (ValueKind::Void, _) => Err(Mismatch("void is not a parameter")),
    }
}

/// A C identifier of 1 to `max` bytes.
fn symbol_well_formed(name: &str, max: usize) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Lowercase hex with two digits per byte (empty is allowed).
fn hex_well_formed(text: &str) -> bool {
    text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !hex_well_formed(text) {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => byte - b'0',
        _ => byte - b'a' + 10,
    };
    Some(
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[high, low]| (digit(high) << 4) | digit(low))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_messages_decode_to_their_limit() {
        for limit in Limit::ALL {
            let error: serde_json::Error = limit.error();
            let message = format!("{error} at line 3 column 9");
            assert_eq!(Limit::decode(&message), Some(limit));
        }
        assert_eq!(Limit::decode("invalid type: string"), None);
        assert_eq!(Limit::decode(&format!("{LIMIT_MARK}99")), None);
        assert_eq!(Limit::decode(LIMIT_MARK), None);
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(decode_hex("00a5ff"), Some(vec![0x00, 0xa5, 0xff]));
        assert_eq!(decode_hex(""), Some(Vec::new()));
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("0A"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    #[test]
    fn fill_blocks_repeat_their_pattern_and_refuse_oversize() {
        let fill = Block::Fill(Fill {
            pattern: "a5b6".to_owned(),
            len: 5,
        });
        assert_eq!(fill.bytes(), Some(vec![0xa5, 0xb6, 0xa5, 0xb6, 0xa5]));
        let huge = Block::Fill(Fill {
            pattern: "00".to_owned(),
            len: MAX_BLOCK_BYTES + 1,
        });
        assert_eq!(huge.bytes(), None);
    }
}
