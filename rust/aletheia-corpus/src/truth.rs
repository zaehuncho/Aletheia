//! Ground truth v1, format `aletheia.truth` (suite plan T17 section 4.3).
//!
//! One truth document describes one built variant (`program@recipe`). Every
//! item records how sure the truth is (`confidence`) and where it came from
//! (`source`), so a scorer can exclude approximate items and a reviewer can
//! see which extractor to question when truth and engine disagree.
//!
//! The P2 skeleton defines every section of section 4.3 even though no
//! extractor fills most of them yet: `functions`, `types`, `globals`, `cfi`,
//! `strings`, `api_calls`, `structure`, `sites`, `vm`, `packing`,
//! `components`, `managed`, `pyc`, `driver`, `rpc`, `crash`, `memory`,
//! `net`, and `reach`. List sections default to empty and singleton
//! sections to absent.
//!
//! The ordinary-code corpus (truth-objects package) adds, additively and
//! within version 1: per-global `section`, `origin`, `object`, `aliases`,
//! and `pointer_fields` (all optional), and the `pointer_slots` list, one
//! entry per base-relocated address-sized slot of the image with the RVA
//! its value names. Its extractor ([`crate::identity`]) writes into
//! `globals` exactly the data objects of the image's writable sections, so
//! a native oracle can compare declared mutable objects, pointer-aware,
//! instead of whole sections.
//!
//! Truth is produced and consumed by this crate, and hand-written overrides
//! use the same types, so the reader is strict: unknown fields are rejected
//! and the `format` and `version` are checked first. Addresses are RVAs for
//! PE and virtual addresses for ELF and Mach-O, as `u64`.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::envelope::{self, EnvelopeError};
use crate::manifest::VariantId;

/// `format` of a truth document.
pub const TRUTH_FORMAT: &str = "aletheia.truth";
/// The only truth version this reader accepts.
pub const TRUTH_VERSION: u32 = 1;
/// Largest truth document, in bytes.
pub const MAX_TRUTH_BYTES: u64 = 64 * 1024 * 1024;
/// Most items in any one truth list (for example `functions`). Larger than
/// the engine's 65,536-record cap so `gen/large_pe.rs` truth (100,000
/// functions) fits.
pub const MAX_TRUTH_ITEMS: usize = 1_000_000;

/// Why a truth document was refused.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TruthError {
    #[error("{}: cannot read: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{}: larger than the {limit}-byte truth limit", path.display())]
    TooLarge { path: PathBuf, limit: u64 },
    #[error("{}: invalid JSON: {message}", path.display())]
    Syntax { path: PathBuf, message: String },
    #[error("{}: the top level is not a JSON object", path.display())]
    NotAnObject { path: PathBuf },
    #[error("{}: format is {}, expected {TRUTH_FORMAT:?}", path.display(), found.as_deref().unwrap_or("missing"))]
    WrongFormat {
        path: PathBuf,
        found: Option<String>,
    },
    #[error("{}: version is {}, expected {TRUTH_VERSION}", path.display(), found.as_deref().unwrap_or("missing"))]
    WrongVersion {
        path: PathBuf,
        found: Option<String>,
    },
    #[error("{}: unknown field {field:?}", path.display())]
    UnknownField { path: PathBuf, field: String },
    #[error("{}: {message}", path.display())]
    Invalid { path: PathBuf, message: String },
    #[error("{}: {field}: {reason}", path.display())]
    InvalidValue {
        path: PathBuf,
        field: &'static str,
        reason: &'static str,
    },
    #[error("{}: more than {limit} {what}", path.display())]
    TooMany {
        path: PathBuf,
        what: &'static str,
        limit: usize,
    },
}

impl TruthError {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::TooLarge { .. } => "too_large",
            Self::Syntax { .. } => "syntax",
            Self::NotAnObject { .. } => "not_an_object",
            Self::WrongFormat { .. } => "wrong_format",
            Self::WrongVersion { .. } => "wrong_version",
            Self::UnknownField { .. } => "unknown_field",
            Self::Invalid { .. } => "invalid",
            Self::InvalidValue { .. } => "invalid_value",
            Self::TooMany { .. } => "too_many",
        }
    }

    fn from_envelope(path: &Path, error: EnvelopeError) -> Self {
        let path = path.to_path_buf();
        match error {
            EnvelopeError::Io(source) => Self::Io { path, source },
            EnvelopeError::TooLarge => Self::TooLarge {
                path,
                limit: MAX_TRUTH_BYTES,
            },
            EnvelopeError::Syntax(message) => Self::Syntax { path, message },
            EnvelopeError::NotAnObject => Self::NotAnObject { path },
            EnvelopeError::WrongFormat(found) => Self::WrongFormat { path, found },
            EnvelopeError::WrongVersion(found) => Self::WrongVersion { path, found },
            EnvelopeError::UnknownField(field) => Self::UnknownField { path, field },
            EnvelopeError::Invalid(message) => Self::Invalid { path, message },
        }
    }
}

/// How exact a truth item is. `/O2` line-table mappings are `approximate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Exact,
    Approximate,
}

/// Where a truth item came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruthSource {
    Pdb,
    Map,
    Dwarf,
    PortablePdb,
    Pyc,
    Sites,
    Override,
    Generator,
    Declared,
    /// The image's base relocation table (`.reloc`).
    BaseRelocations,
}

/// An address range `[start, start + size)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub start: u64,
    pub size: u64,
}

// ----- functions ------------------------------------------------------------

/// Static-library origin of a function (DBI module and section contributions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryOrigin {
    pub module: String,
    pub lib: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Param {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    /// Register or stack location, for example `rcx` or `[rsp+0x28]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRange {
    pub register: String,
    pub range: Range,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Local {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_offset: Option<i64>,
    #[serde(default)]
    pub register_ranges: Vec<RegisterRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inlinee {
    pub name: String,
    pub ranges: Vec<Range>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionTruth {
    pub name: String,
    pub rva: u64,
    pub chunks: Vec<Range>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<LibraryOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convention: Option<String>,
    #[serde(default)]
    pub params: Vec<Param>,
    #[serde(rename = "return", default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noreturn: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_size: Option<u64>,
    #[serde(default)]
    pub locals: Vec<Local>,
    #[serde(default)]
    pub inlinees: Vec<Inlinee>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- types, globals, cfi --------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeKind {
    Struct,
    Union,
    Class,
    Enum,
    Typedef,
    Pointer,
    Array,
    Scalar,
    Function,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldTruth {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_size: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enumerator {
    pub name: String,
    /// Wide enough for every signed 64-bit and unsigned 64-bit value.
    pub value: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeTruth {
    pub name: String,
    pub kind: TypeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default)]
    pub fields: Vec<FieldTruth>,
    #[serde(default)]
    pub enumerators: Vec<Enumerator>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

/// What put a data object into the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataOrigin {
    /// Declared in a corpus (or vendored) source: a PDB data symbol of a
    /// corpus object.
    Corpus,
    /// A string literal the compiler placed in a corpus object (`$SG...`).
    Literal,
    /// Any other compiler-made symbol of a corpus object.
    Compiler,
    /// C runtime data: a member of a runtime library, or a runtime support
    /// variable the compiler emits into a corpus object (such as
    /// `__isa_available`).
    Crt,
    /// A linker-made symbol.
    Linker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalTruth {
    pub name: String,
    pub rva: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// The PE section holding it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<DataOrigin>,
    /// The linker input that contributed it (the MAP `Lib:Object` column:
    /// an object file, or `lib:member`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Other names of the same object (MAP spellings, aliases at the same
    /// RVA).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Offsets from `rva` of the address-sized pointers its declared type
    /// holds, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointer_fields: Vec<u64>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

/// One address-sized slot the base relocation table marks as holding an
/// image address: at `rva`, the preferred-base value names `target_rva`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointerSlotTruth {
    pub rva: u64,
    /// The slot's size in bytes (8 on x64).
    pub size: u64,
    pub target_rva: u64,
    /// The section holding the slot.
    pub section: String,
    /// Whether that section is writable.
    pub writable: bool,
    /// The section holding the target; absent for a target in the headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_section: Option<String>,
    /// The declared data object holding the slot, when one does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<DataOrigin>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

/// One CFA row: from `address` on, the CFA is `register + offset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CfaRow {
    pub address: u64,
    pub register: String,
    pub offset: i64,
}

/// Per-function CFA rows from `.eh_frame` or `.debug_frame` (T07-M10, M11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CfiTruth {
    pub function_rva: u64,
    pub rows: Vec<CfaRow>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- strings and API calls --------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringStorage {
    Literal,
    Stack,
    Vector,
    Resource,
    MessageTable,
    Decoded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncodingLayer {
    pub scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encoding {
    pub layers: Vec<EncodingLayer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StringTruth {
    pub plaintext: String,
    pub storage: StringStorage,
    /// `null` for a plain literal.
    pub encoding: Option<Encoding>,
    pub site_rva: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder_rva: Option<u64>,
    #[serde(default)]
    pub call_site_rvas: Vec<u64>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCallTruth {
    pub call_site_rva: u64,
    /// `dll!name`.
    pub api: String,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- structure and obfuscation sites ---------------------------------------

/// Source control structure of one function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructureTruth {
    pub function: String,
    pub ifs: u32,
    pub loops: u32,
    pub switches: u32,
    pub gotos: u32,
    pub breaks: u32,
    pub continues: u32,
    pub max_nesting: u32,
    pub confidence: Confidence,
    pub source: TruthSource,
}

/// One inserted obfuscation or string construct, located through its
/// `#line` site id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteTruth {
    pub id: u32,
    pub kind: String,
    pub ranges: Vec<Range>,
    pub eliminated_by_compiler: bool,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- virtualization and packing ---------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRole {
    pub rva: u64,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmHandler {
    pub rva: u64,
    pub class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmInstruction {
    pub offset: u64,
    pub text: String,
}

/// VM truth; T12's rung truth imports into this section (master plan D24).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmTruth {
    pub entry_rva: u64,
    pub dispatcher_rva: u64,
    pub roles: Vec<VmRole>,
    pub handlers: Vec<VmHandler>,
    pub bytecode: Vec<VmInstruction>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectionHash {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IatSlot {
    pub rva: u64,
    /// `dll!name`.
    pub api: String,
}

/// One stage of a T01 staged fixture, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub kind: String,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackingTruth {
    pub oep_rva: u64,
    /// Per-section SHA-256 of the plain twin's image.
    pub sections: Vec<SectionHash>,
    pub iat_slots: Vec<IatSlot>,
    #[serde(default)]
    pub stages: Vec<Stage>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- components, managed, pyc ----------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    GoModule,
    Rustc,
    Library,
}

/// A linked component (Go module, rustc commit, library version), for T05.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentTruth {
    pub kind: ComponentKind,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<String>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencePoint {
    pub il_offset: u32,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedMethod {
    pub token: u32,
    pub name: String,
    pub il_range: Range,
    #[serde(default)]
    pub sequence_points: Vec<SequencePoint>,
}

/// Managed truth from `System.Reflection.Metadata` (T19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedTruth {
    pub methods: Vec<ManagedMethod>,
    pub user_strings: Vec<String>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PycCode {
    pub name: String,
    pub first_line: u32,
    pub names: Vec<String>,
}

/// `.pyc` truth from the producing interpreter's `dis` (T19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PycTruth {
    pub code_objects: Vec<PycCode>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- driver and RPC (T20) ---------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MajorFunction {
    pub index: u32,
    pub rva: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ioctl {
    pub code: u32,
    /// `buffered`, `in_direct`, `out_direct`, or `neither`.
    pub method: String,
    /// `any`, `read`, `write`, or `read_write`.
    pub access: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_rva: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewCandidate {
    pub rva: u64,
    pub note: String,
}

/// An IOCTL test vector for the M31 logic twin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoctlVector {
    pub ioctl: u32,
    pub input_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlantedBug {
    pub rva: u64,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverTruth {
    pub device_names: Vec<String>,
    pub link_names: Vec<String>,
    pub major_functions: Vec<MajorFunction>,
    pub ioctls: Vec<Ioctl>,
    #[serde(default)]
    pub review_candidates: Vec<ReviewCandidate>,
    #[serde(default)]
    pub vectors: Vec<IoctlVector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planted_bug: Option<PlantedBug>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opnum {
    pub opnum: u32,
    pub routine_rva: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcTruth {
    pub interface_uuid: String,
    /// `major.minor`.
    pub interface_version: String,
    pub opnums: Vec<Opnum>,
    pub stub_table_rvas: Vec<u64>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- crash, memory, network -------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrashTruth {
    pub exception_code: u32,
    pub fault_rva: u64,
    /// Innermost first.
    pub call_chain_rvas: Vec<u64>,
    pub modules: Vec<String>,
    pub dump_sha256: String,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlantedHook {
    pub site_rva: u64,
    pub original_hex: String,
    pub patched_hex: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectedRegion {
    pub size: u64,
    pub protection: String,
    pub payload_sha256: String,
    pub marker: String,
}

/// M28 memory-scan truth: what the fixture plants in its own process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryTruth {
    pub hooks: Vec<PlantedHook>,
    pub injected: Vec<InjectedRegion>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    /// `address:port`; documentation addresses only.
    pub client: String,
    pub server: String,
    pub protocol: String,
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded: Option<String>,
    #[serde(default)]
    pub iocs: Vec<String>,
}

/// M30 network truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetTruth {
    pub flows: Vec<Flow>,
    pub confidence: Confidence,
    pub source: TruthSource,
}

/// A block and an input known to reach it (T09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachTruth {
    pub block_rva: u64,
    pub input_hex: String,
    pub confidence: Confidence,
    pub source: TruthSource,
}

// ----- the document -----------------------------------------------------------

/// One variant's truth document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Truth {
    pub format: String,
    pub version: u32,
    pub variant: VariantId,
    #[serde(default)]
    pub functions: Vec<FunctionTruth>,
    #[serde(default)]
    pub types: Vec<TypeTruth>,
    #[serde(default)]
    pub globals: Vec<GlobalTruth>,
    #[serde(default)]
    pub pointer_slots: Vec<PointerSlotTruth>,
    #[serde(default)]
    pub cfi: Vec<CfiTruth>,
    #[serde(default)]
    pub strings: Vec<StringTruth>,
    #[serde(default)]
    pub api_calls: Vec<ApiCallTruth>,
    #[serde(default)]
    pub structure: Vec<StructureTruth>,
    #[serde(default)]
    pub sites: Vec<SiteTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packing: Option<PackingTruth>,
    #[serde(default)]
    pub components: Vec<ComponentTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<ManagedTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pyc: Option<PycTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<DriverTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc: Option<RpcTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash: Option<CrashTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetTruth>,
    #[serde(default)]
    pub reach: Vec<ReachTruth>,
}

impl Truth {
    /// Reads and checks a truth document.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, TruthError> {
        let path = path.as_ref();
        let bytes = envelope::read_bounded(path, MAX_TRUTH_BYTES)
            .map_err(|error| TruthError::from_envelope(path, error))?;
        Self::from_slice(&bytes, path)
    }

    /// Parses and checks a truth document. `origin` names it in errors.
    pub fn from_slice(bytes: &[u8], origin: &Path) -> Result<Self, TruthError> {
        let truth: Self =
            envelope::parse(bytes, MAX_TRUTH_BYTES, TRUTH_FORMAT, TRUTH_VERSION.into())
                .map_err(|error| TruthError::from_envelope(origin, error))?;
        truth.validate(origin)?;
        Ok(truth)
    }

    fn validate(&self, origin: &Path) -> Result<(), TruthError> {
        let count = |what, len: usize| {
            if len > MAX_TRUTH_ITEMS {
                Err(TruthError::TooMany {
                    path: origin.to_path_buf(),
                    what,
                    limit: MAX_TRUTH_ITEMS,
                })
            } else {
                Ok(())
            }
        };
        count("functions", self.functions.len())?;
        count("types", self.types.len())?;
        count("globals", self.globals.len())?;
        count("pointer_slots", self.pointer_slots.len())?;
        count("cfi", self.cfi.len())?;
        count("strings", self.strings.len())?;
        count("api_calls", self.api_calls.len())?;
        count("structure", self.structure.len())?;
        count("sites", self.sites.len())?;
        count("components", self.components.len())?;
        count("reach", self.reach.len())?;

        let invalid = |field, reason| TruthError::InvalidValue {
            path: origin.to_path_buf(),
            field,
            reason,
        };
        let sha = |field, text: &str| {
            if envelope::is_sha256_hex(text) {
                Ok(())
            } else {
                Err(invalid(field, "not a lowercase hex SHA-256"))
            }
        };
        let hex = |field, text: &str| {
            if text.len().is_multiple_of(2) && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(invalid(field, "not an even-length hex string"))
            }
        };
        let api = |field, text: &str| match text.split_once('!') {
            Some((module, name)) if !module.is_empty() && !name.is_empty() => Ok(()),
            _ => Err(invalid(field, "not of the form dll!name")),
        };

        let mut slots = BTreeSet::new();
        for slot in &self.pointer_slots {
            if !slots.insert(slot.rva) {
                return Err(invalid("pointer_slots[].rva", "duplicate slot"));
            }
            if slot.size == 0 || slot.rva.checked_add(slot.size).is_none() {
                return Err(invalid(
                    "pointer_slots[].size",
                    "empty or past the address space",
                ));
            }
        }
        for global in &self.globals {
            let fields = &global.pointer_fields;
            if fields.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(invalid(
                    "globals[].pointer_fields",
                    "not sorted without duplicates",
                ));
            }
            if let (Some(size), Some(last)) = (global.size, fields.last())
                && last.checked_add(8).is_none_or(|end| end > size)
            {
                return Err(invalid(
                    "globals[].pointer_fields",
                    "a pointer field leaves the object",
                ));
            }
        }
        let mut site_ids = BTreeSet::new();
        for site in &self.sites {
            if !site_ids.insert(site.id) {
                return Err(invalid("sites[].id", "duplicate site id"));
            }
        }
        for call in &self.api_calls {
            api("api_calls[].api", &call.api)?;
        }
        if let Some(packing) = &self.packing {
            for section in &packing.sections {
                sha("packing.sections[].sha256", &section.sha256)?;
            }
            for slot in &packing.iat_slots {
                api("packing.iat_slots[].api", &slot.api)?;
            }
            for stage in &packing.stages {
                sha("packing.stages[].payload_sha256", &stage.payload_sha256)?;
            }
        }
        if let Some(driver) = &self.driver {
            for vector in &driver.vectors {
                hex("driver.vectors[].input_hex", &vector.input_hex)?;
                if let Some(expected) = &vector.expected_hex {
                    hex("driver.vectors[].expected_hex", expected)?;
                }
            }
        }
        if let Some(crash) = &self.crash {
            sha("crash.dump_sha256", &crash.dump_sha256)?;
        }
        if let Some(memory) = &self.memory {
            for hook in &memory.hooks {
                hex("memory.hooks[].original_hex", &hook.original_hex)?;
                hex("memory.hooks[].patched_hex", &hook.patched_hex)?;
            }
            for region in &memory.injected {
                sha("memory.injected[].payload_sha256", &region.payload_sha256)?;
            }
        }
        if let Some(net) = &self.net {
            for flow in &net.flows {
                sha("net.flows[].payload_sha256", &flow.payload_sha256)?;
            }
        }
        for reach in &self.reach {
            hex("reach[].input_hex", &reach.input_hex)?;
        }
        Ok(())
    }
}
