//! Identity truth for the ordinary-code corpus (corpus design section 3,
//! "Identities"; WP5): the design's MAP-plus-PDB minimum, because no T17-M3
//! truth extractor exists in this crate yet.
//!
//! The identity key is `(program id, export name)`, authored in
//! `program.json`. For one built variant, [`extract`] writes
//! `functions[]` of an `aletheia.truth` v1 document: per export, in manifest
//! order, its name, RVA, and chunks from the PDB, after checking every entry
//! against three other sources that do not depend on the PDB reader:
//!
//! 1. **Export table.** The DLL exports the name exactly once, at the PDB
//!    RVA (`/INCREMENTAL:NO`, so there is no thunk in between).
//! 2. **`/MAP`.** The "Publics by Value" table lists the name exactly once,
//!    as a function (`f`), from the same object file the PDB module names;
//!    its `Rva+Base` minus the preferred load address, and its
//!    `section:offset` through the PE section table, both equal the PDB RVA;
//!    and the preferred load address is the image base. The `Lib:Object`
//!    column separates corpus objects from C runtime import thunks
//!    (`vcruntime:VCRUNTIME140.dll`, `ucrt:api-ms-win-crt-*.dll`), which
//!    are reported apart and are never identities.
//! 3. **Declared source.** The line-table entry at the function's first
//!    byte names the declared file (path suffix and, for a SHA-256 file
//!    checksum, the hash of the repository file), and its line lies in the
//!    definition's header: from the declared line to the first `{` at or
//!    after it. At `/Od` that is required ([`LineClass::Exact`]). At `/O2`
//!    the first instruction may come from the body, so a function whose
//!    first line is later but whose every line-table entry in the declared
//!    file is at or after the declared line is [`LineClass::Approximate`];
//!    anything else is an error. Line results go into the extraction
//!    report, not the truth: the RVA and chunks are exact at both levels.
//!
//! Also checked: each procedure is a global (`S_GPROC32`) in a module whose
//! object is one of the program's compiled sources; every chunk lies inside
//! `.text`; every `.pdata` entry that starts inside a chunk ends inside it;
//! and no two identities share an RVA (`/OPT:NOICF`).
//!
//! Reported for information only (never in the denominator): static
//! functions of the corpus objects (design section 2, rule 4), global
//! functions of corpus objects that are not exported, and the import thunks.
//!
//! **Declared mutable objects and pointer slots** (extractor version 2,
//! the truth-objects package; what the native oracle compares instead of
//! a whole writable-section hash). The truth's `globals[]` lists every data
//! object of the image's writable data sections, and `pointer_slots[]`
//! every address-sized slot the base relocation table marks, in writable
//! or read-only data, with the RVA its preferred-base value names. Sources
//! and checks, each refusal its own [`IdentityError`] code:
//!
//! - **PDB data symbols** (`S_GDATA32`, `S_LDATA32` of every module stream
//!   and of the global symbol stream) in data sections give the name (a
//!   function-local static is `function::name`), the RVA, the exact size
//!   (from the TPI type, [`tpi::TypeTable::size_of`]), and the offsets of
//!   the pointers the type declares ([`tpi::TypeTable::pointer_offsets`]).
//!   Symbols at one RVA must agree on the size.
//! - **`/MAP`**: every PDB data object needs a MAP symbol at the same RVA
//!   (both address forms, each checked), from the module's own object; the
//!   MAP's `Lib:Object` column labels each object [`DataOrigin`]: `corpus`
//!   (a PDB symbol of a corpus object), `literal` (`$SG...`), `compiler`,
//!   `crt` (a runtime library member, or a runtime support variable such
//!   as `__isa_available` the compiler emits into a corpus object; see
//!   [`CRT_SUPPORT_DATA`]), or `linker`. A MAP data symbol of a writable
//!   section with no PDB symbol is an object too, sized to the next object
//!   or the end of its MAP group (`.data`, `.bss`), `approximate`, source
//!   `map`.
//! - **Layout**: every object lies inside its section and its MAP group,
//!   writable objects do not overlap, and every pointer field lies inside
//!   its object.
//! - **Base relocations** ([`image::ImageLayout::relocations`]): only
//!   `DIR64` slots, each in a data section's initialized bytes (a slot in
//!   code is refused), each target inside the image; a slot inside a
//!   PDB-typed object must be at one of the object's pointer fields, and
//!   no slot may straddle an object's end.
//!
//! The PDB is read under [`pdb::Pdb`]'s aggregate budget: [`extract`] reads
//! every DBI module once, and a PDB whose modules share a stream, or whose
//! module streams together are larger than the file (or another aggregate
//! limit of [`pdb::PdbLimits`]), is refused as [`IdentityError::Pdb`].
//!
//! Nothing here executes the DLL or runs any Aletheia analysis over it.

pub mod image;
pub mod map;
pub mod pdb;
pub mod tpi;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::build::pe::{Image, PeError, Section};
use crate::envelope;
use crate::manifest::{Corpus, Program, Recipe, VariantId};
use crate::paths;
use crate::truth::{
    Confidence, DataOrigin, FunctionTruth, GlobalTruth, PointerSlotTruth, Range, TRUTH_FORMAT,
    TRUTH_VERSION, Truth, TruthSource,
};
use image::{ImageError, ImageLayout, Relocation, SLOT_BYTES};
use map::{MapError, MapFile, MapSymbol, Origin};
use pdb::{CHECKSUM_SHA256, DataSymbol, ModuleDebug, Pdb, PdbError, Procedure};
use tpi::TypeTable;

/// Bumped whenever the extractor changes what it writes or checks.
/// Version 2 adds the declared mutable objects (`globals[]`) and the
/// pointer slots (`pointer_slots[]`).
pub const EXTRACTOR_VERSION: u32 = 2;
/// Runtime support variables the compiler may emit into a corpus object;
/// their data is labelled [`DataOrigin::Crt`], not `corpus`.
pub const CRT_SUPPORT_DATA: [&str; 6] = [
    "__isa_available",
    "__isa_available_default",
    "__favor",
    "__security_cookie",
    "__security_cookie_complement",
    "_fltused",
];
/// Largest declared source file read, in bytes.
pub const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024;
/// Most lines searched after the declared line for the opening `{`.
pub const MAX_HEADER_LINES: usize = 64;
/// Most `.pdata` entries read.
pub const MAX_UNWIND_ENTRIES: usize = 1_000_000;

/// Why an identity could not be extracted. Every variant is a refusal: the
/// extractor never writes truth it could not check.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityError {
    #[error("variant {0} is not in the corpus")]
    UnknownVariant(String),
    #[error("recipe {recipe:?}: {reason}")]
    UnsupportedRecipe {
        recipe: String,
        reason: &'static str,
    },
    #[error("DLL: {0}")]
    Image(PeError),
    #[error("PDB: {0}")]
    Pdb(PdbError),
    #[error("MAP: {0}")]
    Map(MapError),
    #[error("{name}: exported {count} times (expected once)")]
    ExportCount { name: String, count: usize },
    #[error("{name}: {count} global procedures in corpus objects (expected one)")]
    PdbCount { name: String, count: usize },
    #[error("{name}: the procedure is in module {module:?}, not a corpus object")]
    NotCorpusModule { name: String, module: String },
    #[error("{name}: PDB section {segment} is not in the image")]
    BadSegment { name: String, segment: u16 },
    #[error("{name}: PDB RVA {pdb:#x} but export RVA {export:#x}")]
    ExportRva { name: String, pdb: u64, export: u64 },
    #[error("{name}: {count} MAP publics (expected one)")]
    MapCount { name: String, count: usize },
    #[error("{name}: MAP origin {found:?}, expected object {expected:?}")]
    MapOrigin {
        name: String,
        found: String,
        expected: String,
    },
    #[error("{name}: the MAP public is not marked as a function")]
    MapNotFunction { name: String },
    /// `form` names the MAP address that disagrees: `Rva+Base` or
    /// `section:offset`. Each is checked on its own.
    #[error("{name}: MAP {form} gives RVA {map:#x}, PDB {pdb:#x}")]
    MapRva {
        name: String,
        form: &'static str,
        map: u64,
        pdb: u64,
    },
    #[error("MAP preferred load address {map:#x} is not the image base {image:#x}")]
    BaseMismatch { map: u64, image: u64 },
    #[error("{name}: chunk at {start:#x} (+{size:#x}) is not inside .text")]
    ChunkOutsideText { name: String, start: u64, size: u64 },
    #[error("{name}: .pdata entry {begin:#x}..{end:#x} leaves its chunk")]
    UnwindOutside { name: String, begin: u64, end: u64 },
    #[error("{name}: no line-table entry at the function start")]
    NoLines { name: String },
    #[error("{name}: the line table names {found:?}, not the declared {declared:?}")]
    LineFile {
        name: String,
        found: String,
        declared: String,
    },
    #[error("{name}: the PDB SHA-256 of {declared:?} differs from the repository file")]
    Checksum { name: String, declared: String },
    #[error("{name}: first line {found}, outside the definition header {start}..={end}")]
    Line {
        name: String,
        found: u32,
        start: u32,
        end: u32,
    },
    #[error("{name}: no declared source location")]
    NoSource { name: String },
    #[error("{path}: declared source refused: {reason}")]
    Source { path: String, reason: String },
    #[error("the procedure {name} at the local callee RVA is an exported identity")]
    LocalIsExport { name: String },
    #[error("{first} and {second} share RVA {rva:#x}")]
    SharedRva {
        first: String,
        second: String,
        rva: u64,
    },
    #[error("too many {0}")]
    TooMany(&'static str),
    #[error("DLL headers or relocations: {0}")]
    Layout(ImageError),
    #[error("data {name}: its type gives no size or pointer layout: {error}")]
    DataType { name: String, error: PdbError },
    #[error("data at {rva:#x}: {first} is {first_size} bytes, {second} is {second_size}")]
    DataSizeConflict {
        rva: u64,
        first: String,
        first_size: u64,
        second: String,
        second_size: u64,
    },
    #[error("data {name}: zero bytes")]
    EmptyData { name: String },
    #[error("data {name} at {rva:#x}: no MAP data symbol at that RVA")]
    DataNotInMap { name: String, rva: u64 },
    #[error("data {name}: MAP origin {found:?}, expected {expected:?}")]
    DataOrigin {
        name: String,
        found: String,
        expected: String,
    },
    #[error("data {name}: object {object:?} is neither a corpus object nor a library member")]
    UnknownDataOrigin { name: String, object: String },
    #[error("data {name}: MAP section:offset gives {by_section:#x}, Rva+Base {by_address:#x}")]
    MapDataRva {
        name: String,
        by_section: u64,
        by_address: u64,
    },
    #[error("data {name} at {rva:#x} (+{size:#x}) is not inside section {section}")]
    DataOutsideSection {
        name: String,
        rva: u64,
        size: u64,
        section: String,
    },
    #[error("data {name} at {rva:#x} is not inside one MAP group")]
    DataNoGroup { name: String, rva: u64 },
    #[error("data {first} (to {end:#x}) overlaps {second} at {rva:#x}")]
    DataOverlap {
        first: String,
        end: u64,
        second: String,
        rva: u64,
    },
    #[error("relocation at {rva:#x} is in non-data section {section}")]
    RelocationInCode { rva: u64, section: String },
    #[error("relocation at {rva:#x} targets {target:#x}, in no section and past the headers")]
    RelocationTarget { rva: u64, target: u64 },
    #[error("relocation at {rva:#x} is at offset {offset:#x} of {object}, not a pointer field")]
    RelocationNotPointer {
        rva: u64,
        object: String,
        offset: u64,
    },
    #[error("relocation at {rva:#x} straddles the end of {object}")]
    RelocationStraddles { rva: u64, object: String },
}

impl IdentityError {
    /// A stable code naming the variant, for reports and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownVariant(_) => "unknown_variant",
            Self::UnsupportedRecipe { .. } => "unsupported_recipe",
            Self::Image(_) => "image",
            Self::Pdb(_) => "pdb",
            Self::Map(_) => "map",
            Self::ExportCount { .. } => "export_count",
            Self::PdbCount { .. } => "pdb_count",
            Self::NotCorpusModule { .. } => "not_corpus_module",
            Self::BadSegment { .. } => "bad_segment",
            Self::ExportRva { .. } => "export_rva",
            Self::MapCount { .. } => "map_count",
            Self::MapOrigin { .. } => "map_origin",
            Self::MapNotFunction { .. } => "map_not_function",
            Self::MapRva { .. } => "map_rva",
            Self::BaseMismatch { .. } => "base_mismatch",
            Self::ChunkOutsideText { .. } => "chunk_outside_text",
            Self::UnwindOutside { .. } => "unwind_outside",
            Self::NoLines { .. } => "no_lines",
            Self::LineFile { .. } => "line_file",
            Self::Checksum { .. } => "checksum",
            Self::Line { .. } => "line",
            Self::NoSource { .. } => "no_source",
            Self::Source { .. } => "source",
            Self::LocalIsExport { .. } => "local_is_export",
            Self::SharedRva { .. } => "shared_rva",
            Self::TooMany(_) => "too_many",
            Self::Layout(_) => "layout",
            Self::DataType { .. } => "data_type",
            Self::DataSizeConflict { .. } => "data_size_conflict",
            Self::EmptyData { .. } => "empty_data",
            Self::DataNotInMap { .. } => "data_not_in_map",
            Self::DataOrigin { .. } => "data_origin",
            Self::UnknownDataOrigin { .. } => "unknown_data_origin",
            Self::MapDataRva { .. } => "map_data_rva",
            Self::DataOutsideSection { .. } => "data_outside_section",
            Self::DataNoGroup { .. } => "data_no_group",
            Self::DataOverlap { .. } => "data_overlap",
            Self::RelocationInCode { .. } => "relocation_in_code",
            Self::RelocationTarget { .. } => "relocation_target",
            Self::RelocationNotPointer { .. } => "relocation_not_pointer",
            Self::RelocationStraddles { .. } => "relocation_straddles",
        }
    }
}

/// How strictly the first line of a function is checked, from the
/// recipe's optimization flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineRule {
    /// `/Od`: the first line must be in the definition header.
    Strict,
    /// `/O1`, `/O2`, `/Ox`: see [`LineClass::Approximate`].
    Approximate,
}

impl LineRule {
    /// The rule for `recipe`'s compiler flags: exactly one optimization
    /// flag among `/Od`, `/O1`, `/O2`, `/Ox` (case-insensitive, `/` or `-`).
    pub fn for_recipe(recipe: &Recipe) -> Result<Self, IdentityError> {
        let mut found = None;
        for flag in &recipe.toolchain.flags {
            let lower = flag.to_ascii_lowercase();
            let rule = match lower.trim_start_matches(['/', '-']) {
                "od" => Self::Strict,
                "o1" | "o2" | "ox" => Self::Approximate,
                _ => continue,
            };
            if found.replace(rule).is_some() {
                return Err(IdentityError::UnsupportedRecipe {
                    recipe: recipe.id.clone(),
                    reason: "more than one optimization flag",
                });
            }
        }
        found.ok_or_else(|| IdentityError::UnsupportedRecipe {
            recipe: recipe.id.clone(),
            reason: "no /Od, /O1, /O2, or /Ox flag",
        })
    }
}

/// How the first line of a function matched its declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineClass {
    /// The first line-table entry is in the definition header.
    Exact,
    /// Optimized code only: the first entry is later, and every entry of
    /// the function in the declared file is at or after the declared line.
    Approximate,
}

/// Whether the PDB file checksum was compared with the repository file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumCheck {
    /// A SHA-256 checksum equal to the repository file's.
    Sha256Match,
    /// The PDB recorded another checksum kind, so only the path was checked.
    NotSha256,
}

/// The line check of one identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineCheck {
    pub declared: u32,
    /// The line of the first `{` at or after `declared`.
    pub header_end: u32,
    /// The line of the line-table entry at the function's first byte.
    pub first: u32,
    pub class: LineClass,
    pub checksum: ChecksumCheck,
}

/// One checked identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    pub rva: u64,
    pub chunks: Vec<Range>,
    /// The object file the PDB module and the MAP name.
    pub object: String,
    pub line: LineCheck,
    /// `.pdata` entries that start inside the function (0 for a leaf).
    pub unwind_entries: u32,
}

/// The result of [`extract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extraction {
    pub variant: VariantId,
    pub rule: LineRule,
    pub identities: Vec<Identity>,
    /// Static procedures of corpus objects (not in the denominator).
    pub static_functions: Vec<String>,
    /// Global procedures of corpus objects that are not exported.
    pub unexported_globals: Vec<String>,
    /// MAP functions from library members, as `member!name`.
    pub import_thunks: Vec<String>,
    /// The data objects of the writable sections, by RVA (truth
    /// `globals[]`).
    pub globals: Vec<GlobalTruth>,
    /// Every base-relocated slot, by RVA (truth `pointer_slots[]`).
    pub pointer_slots: Vec<PointerSlotTruth>,
}

impl Extraction {
    /// The truth document: `functions[]`, one per identity, in manifest
    /// order, `exact` and sourced from the PDB; `globals[]` and
    /// `pointer_slots[]` as extracted.
    pub fn truth(&self) -> Truth {
        let functions = self
            .identities
            .iter()
            .map(|identity| FunctionTruth {
                name: identity.name.clone(),
                rva: identity.rva,
                chunks: identity.chunks.clone(),
                library: None,
                convention: None,
                params: Vec::new(),
                return_type: None,
                noreturn: None,
                frame_size: None,
                locals: Vec::new(),
                inlinees: Vec::new(),
                confidence: Confidence::Exact,
                source: TruthSource::Pdb,
            })
            .collect();
        Truth {
            format: TRUTH_FORMAT.to_owned(),
            version: TRUTH_VERSION,
            variant: self.variant.clone(),
            functions,
            types: Vec::new(),
            globals: self.globals.clone(),
            pointer_slots: self.pointer_slots.clone(),
            cfi: Vec::new(),
            strings: Vec::new(),
            api_calls: Vec::new(),
            structure: Vec::new(),
            sites: Vec::new(),
            vm: None,
            packing: None,
            components: Vec::new(),
            managed: None,
            pyc: None,
            driver: None,
            rpc: None,
            crash: None,
            memory: None,
            net: None,
            reach: Vec::new(),
        }
    }

    /// The truth document as written to disk: pretty JSON and a newline,
    /// so the bytes (and the SHA-256 the freeze record cites) depend only
    /// on the content.
    pub fn truth_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(&self.truth()).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

/// The chunks of `procedure` (named `name`, starting at `rva`): its first
/// chunk and every separated one, each inside `.text`, with every `.pdata`
/// entry that starts inside a chunk ending inside it; and the number of
/// such entries.
fn procedure_chunks(
    name: &str,
    rva: u64,
    procedure: &Procedure,
    sections: &[Section],
    text: &Section,
    unwind: &[(u64, u64)],
) -> Result<(Vec<Range>, u32), IdentityError> {
    let mut chunks = vec![Range {
        start: rva,
        size: u64::from(procedure.length),
    }];
    for &(segment, offset, length) in &procedure.separated {
        let start =
            section_rva(sections, segment, offset).ok_or_else(|| IdentityError::BadSegment {
                name: name.to_owned(),
                segment,
            })?;
        chunks.push(Range {
            start,
            size: u64::from(length),
        });
    }
    let text_start = u64::from(text.virtual_address);
    let text_end = text_start + u64::from(text.virtual_size);
    let mut unwind_count = 0u32;
    for chunk in &chunks {
        let end = chunk.start + chunk.size;
        if chunk.size == 0 || chunk.start < text_start || end > text_end {
            return Err(IdentityError::ChunkOutsideText {
                name: name.to_owned(),
                start: chunk.start,
                size: chunk.size,
            });
        }
        for &(begin, finish) in unwind {
            if begin >= chunk.start && begin < end {
                if finish <= begin || finish > end {
                    return Err(IdentityError::UnwindOutside {
                        name: name.to_owned(),
                        begin,
                        end: finish,
                    });
                }
                unwind_count += 1;
            }
        }
    }
    Ok((chunks, unwind_count))
}

/// The boundary of a non-identity procedure (WP8 round 6): a static or an
/// unexported global function of a corpus object, which an identity calls
/// directly. Its fields mean what [`Identity`]'s do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProcedure {
    pub name: String,
    pub rva: u64,
    pub chunks: Vec<Range>,
    pub object: String,
    /// `S_GPROC32` (an unexported global) rather than `S_LPROC32`.
    pub global: bool,
    pub unwind_entries: u32,
}

/// The boundary of the non-identity procedure at `rva` of `variant`
/// (WP8 round 6), from the same built files and with the same boundary
/// checks as an identity's truth chunks ([`extract`]):
///
/// - exactly one procedure of a corpus object's PDB module starts at `rva`
///   (`S_GPROC32` or `S_LPROC32`), and it is not one the program exports
///   (an export is an identity, never a local callee);
/// - the `/MAP` lists its name exactly once from that object, in "Publics
///   by Value" for a global and in "Static symbols" for a static, as a
///   function, at `rva` by both its `Rva+Base` and its `section:offset`;
///   the MAP's preferred load address is the image base;
/// - its chunks (the procedure's length and every separated block) lie
///   inside `.text`, and every `.pdata` entry that starts inside a chunk
///   ends inside it.
///
/// What an identity has and a local callee cannot is an export-table entry
/// and a declared source line: those tie an exported name to its RVA, and
/// a local callee is named by its RVA alone (the caller's direct-call
/// target). They do not bound the code.
pub fn local_procedure(
    corpus: &Corpus,
    variant: &VariantId,
    files: VariantFiles<'_>,
    rva: u64,
) -> Result<LocalProcedure, IdentityError> {
    let unknown = || IdentityError::UnknownVariant(variant.to_string());
    let program = corpus.program(variant.program()).ok_or_else(unknown)?;
    if !program.recipes.iter().any(|id| id == variant.recipe()) {
        return Err(unknown());
    }
    let image = Image::parse(files.dll).map_err(IdentityError::Image)?;
    let sections = image.sections().to_vec();
    let image_base =
        image_base(files.dll).ok_or(IdentityError::Image(PeError::Truncated("optional header")))?;
    let exports = image.exports().map_err(IdentityError::Image)?;
    let unwind = unwind_entries(files.dll, &image)?;
    let pdb = Pdb::parse(files.pdb).map_err(IdentityError::Pdb)?;
    let map = MapFile::parse(files.map).map_err(IdentityError::Map)?;
    if map.preferred_base != image_base {
        return Err(IdentityError::BaseMismatch {
            map: map.preferred_base,
            image: image_base,
        });
    }
    let text = sections
        .iter()
        .find(|section| section.name == ".text")
        .cloned()
        .ok_or(IdentityError::Image(PeError::Truncated(".text section")))?;
    let objects: BTreeSet<String> = program_objects(program)
        .into_iter()
        .map(|object| object.to_ascii_lowercase())
        .collect();
    let mut found: Vec<(String, Procedure)> = Vec::new();
    for module in pdb.modules() {
        let file = module.file_name().to_owned();
        if !objects.contains(&file.to_ascii_lowercase()) {
            continue;
        }
        let debug = pdb.module_debug(module).map_err(IdentityError::Pdb)?;
        for procedure in debug.procedures {
            if section_rva(&sections, procedure.segment, procedure.offset) == Some(rva) {
                found.push((file.clone(), procedure));
            }
        }
    }
    let label = format!("rva {rva:#x}");
    if found.len() != 1 {
        return Err(IdentityError::PdbCount {
            name: label,
            count: found.len(),
        });
    }
    let (object, procedure) = found.remove(0);
    let name = procedure.name.clone();
    let exported = program.exports.iter().any(|export| export.name == name)
        || exports
            .iter()
            .any(|export| export.name == name || u64::from(export.rva) == rva);
    if exported {
        return Err(IdentityError::LocalIsExport { name });
    }
    let listed: Vec<&MapSymbol> = map
        .symbols
        .iter()
        .filter(|symbol| symbol.name == name && symbol.is_static != procedure.global)
        .filter(|symbol| matches!(&symbol.origin, Origin::Object(found) if found.eq_ignore_ascii_case(&object)))
        .collect();
    if listed.len() != 1 {
        return Err(IdentityError::MapCount {
            name,
            count: listed.len(),
        });
    }
    let symbol = listed[0];
    if !symbol.function {
        return Err(IdentityError::MapNotFunction { name });
    }
    let by_address = symbol.address.checked_sub(map.preferred_base);
    let by_section = section_rva(&sections, symbol.section, symbol.offset);
    for (form, at) in [("Rva+Base", by_address), ("section:offset", by_section)] {
        if at != Some(rva) {
            return Err(IdentityError::MapRva {
                name,
                form,
                map: at.unwrap_or(u64::MAX),
                pdb: rva,
            });
        }
    }
    let (chunks, unwind_count) =
        procedure_chunks(&name, rva, &procedure, &sections, &text, &unwind)?;
    Ok(LocalProcedure {
        name,
        rva,
        chunks,
        object,
        global: procedure.global,
        unwind_entries: unwind_count,
    })
}

/// The built files of one variant.
#[derive(Debug, Clone, Copy)]
pub struct VariantFiles<'a> {
    pub dll: &'a [u8],
    pub pdb: &'a [u8],
    pub map: &'a [u8],
}

/// The `.obj` names of `program`'s compiled sources, as the build driver
/// names them (`<source stem>.obj`).
pub fn program_objects(program: &Program) -> Vec<String> {
    program
        .sources
        .iter()
        .filter_map(|source| {
            let name = source.rsplit('/').next().unwrap_or(source);
            name.strip_suffix(".c").map(|stem| format!("{stem}.obj"))
        })
        .collect()
}

/// Extracts and checks the identities of `variant` from its built files.
pub fn extract(
    corpus: &Corpus,
    variant: &VariantId,
    files: VariantFiles<'_>,
) -> Result<Extraction, IdentityError> {
    let unknown = || IdentityError::UnknownVariant(variant.to_string());
    let program = corpus.program(variant.program()).ok_or_else(unknown)?;
    if !program.recipes.iter().any(|id| id == variant.recipe()) {
        return Err(unknown());
    }
    let recipe = corpus.recipe(variant.recipe()).ok_or_else(unknown)?;
    let rule = LineRule::for_recipe(recipe)?;
    let image = Image::parse(files.dll).map_err(IdentityError::Image)?;
    let sections = image.sections().to_vec();
    let image_base =
        image_base(files.dll).ok_or(IdentityError::Image(PeError::Truncated("optional header")))?;
    let exports = image.exports().map_err(IdentityError::Image)?;
    let unwind = unwind_entries(files.dll, &image)?;
    let pdb = Pdb::parse(files.pdb).map_err(IdentityError::Pdb)?;
    let map = MapFile::parse(files.map).map_err(IdentityError::Map)?;
    if map.preferred_base != image_base {
        return Err(IdentityError::BaseMismatch {
            map: map.preferred_base,
            image: image_base,
        });
    }
    let text = sections
        .iter()
        .find(|section| section.name == ".text")
        .cloned()
        .ok_or(IdentityError::Image(PeError::Truncated(".text section")))?;

    // Every procedure of every module whose object is a corpus object.
    let objects: BTreeSet<String> = program_objects(program)
        .into_iter()
        .map(|object| object.to_ascii_lowercase())
        .collect();
    let mut corpus_modules: Vec<(String, ModuleDebug)> = Vec::new();
    let mut other_procedures: BTreeMap<String, String> = BTreeMap::new();
    let mut module_data: Vec<(Option<String>, DataSymbol)> = Vec::new();
    for module in pdb.modules() {
        let file = module.file_name().to_owned();
        let mut debug = pdb.module_debug(module).map_err(IdentityError::Pdb)?;
        module_data.extend(
            std::mem::take(&mut debug.data)
                .into_iter()
                .map(|symbol| (Some(file.clone()), symbol)),
        );
        if objects.contains(&file.to_ascii_lowercase()) {
            corpus_modules.push((file, debug));
        } else {
            for procedure in debug.procedures {
                other_procedures
                    .entry(procedure.name)
                    .or_insert_with(|| module.name.clone());
            }
        }
    }

    let mut identities = Vec::with_capacity(program.exports.len());
    let mut sources = SourceCache::new(corpus.root());
    let mut exported: BTreeSet<&str> = BTreeSet::new();
    let mut by_rva: BTreeMap<u64, &str> = BTreeMap::new();
    for export in &program.exports {
        let name = export.name.as_str();
        exported.insert(name);
        let matches: Vec<&_> = exports.iter().filter(|e| e.name == name).collect();
        if matches.len() != 1 {
            return Err(IdentityError::ExportCount {
                name: name.to_owned(),
                count: matches.len(),
            });
        }
        let export_rva = u64::from(matches[0].rva);

        let mut found: Vec<(&str, &ModuleDebug, &Procedure)> = Vec::new();
        for (object, debug) in &corpus_modules {
            for procedure in &debug.procedures {
                if procedure.global && procedure.name == name {
                    found.push((object, debug, procedure));
                }
            }
        }
        if found.is_empty()
            && let Some(module) = other_procedures.get(name)
        {
            return Err(IdentityError::NotCorpusModule {
                name: name.to_owned(),
                module: module.clone(),
            });
        }
        if found.len() != 1 {
            return Err(IdentityError::PdbCount {
                name: name.to_owned(),
                count: found.len(),
            });
        }
        let (object, debug, procedure) = found[0];
        let rva = section_rva(&sections, procedure.segment, procedure.offset).ok_or_else(|| {
            IdentityError::BadSegment {
                name: name.to_owned(),
                segment: procedure.segment,
            }
        })?;
        if rva != export_rva {
            return Err(IdentityError::ExportRva {
                name: name.to_owned(),
                pdb: rva,
                export: export_rva,
            });
        }
        check_map(&map, &sections, name, object, rva)?;
        if let Some(first) = by_rva.insert(rva, name) {
            return Err(IdentityError::SharedRva {
                first: first.to_owned(),
                second: name.to_owned(),
                rva,
            });
        }

        let (chunks, unwind_count) =
            procedure_chunks(name, rva, procedure, &sections, &text, &unwind)?;

        let source = export
            .source
            .as_ref()
            .ok_or_else(|| IdentityError::NoSource {
                name: name.to_owned(),
            })?;
        let line = check_line(
            &pdb,
            debug,
            procedure,
            name,
            &source.path,
            source.line,
            rule,
            &mut sources,
        )?;
        identities.push(Identity {
            name: name.to_owned(),
            rva,
            chunks,
            object: object.to_owned(),
            line,
            unwind_entries: unwind_count,
        });
    }

    let mut static_functions = Vec::new();
    let mut unexported_globals = Vec::new();
    for (_, debug) in &corpus_modules {
        for procedure in &debug.procedures {
            if !procedure.global {
                static_functions.push(procedure.name.clone());
            } else if !exported.contains(procedure.name.as_str()) {
                unexported_globals.push(procedure.name.clone());
            }
        }
    }
    static_functions.sort();
    unexported_globals.sort();
    let mut import_thunks: Vec<String> = map
        .symbols
        .iter()
        .filter(|symbol| symbol.function)
        .filter_map(|symbol| match &symbol.origin {
            Origin::Library { member, .. } => Some(format!("{member}!{}", symbol.name)),
            _ => None,
        })
        .collect();
    import_thunks.sort();
    import_thunks.dedup();

    let layout = ImageLayout::parse(files.dll).map_err(IdentityError::Layout)?;
    let relocations = layout
        .relocations(files.dll)
        .map_err(IdentityError::Layout)?;
    module_data.extend(
        pdb.global_data()
            .map_err(IdentityError::Pdb)?
            .into_iter()
            .map(|symbol| (None, symbol)),
    );
    let types = pdb.types().map_err(IdentityError::Pdb)?;
    let data = DataInputs {
        layout: &layout,
        map: &map,
        types: &types,
        objects: &objects,
    };
    let items = data.objects(&module_data)?;
    let pointer_slots = data.slots(&items, &relocations)?;
    let globals = items
        .iter()
        .filter(|item| item.writable)
        .map(DataItem::truth)
        .collect();

    Ok(Extraction {
        variant: variant.clone(),
        rule,
        identities,
        static_functions,
        unexported_globals,
        import_thunks,
        globals,
        pointer_slots,
    })
}

/// One data object found by [`DataInputs::objects`].
#[derive(Debug, Clone)]
struct DataItem {
    name: String,
    rva: u64,
    size: u64,
    section: String,
    writable: bool,
    origin: DataOrigin,
    object: String,
    aliases: BTreeSet<String>,
    pointer_fields: Vec<u64>,
    /// Sized by its PDB type (rather than by the MAP layout).
    typed: bool,
}

impl DataItem {
    fn end(&self) -> u64 {
        self.rva.saturating_add(self.size)
    }

    fn truth(&self) -> GlobalTruth {
        GlobalTruth {
            name: self.name.clone(),
            rva: self.rva,
            size: Some(self.size),
            type_name: None,
            section: Some(self.section.clone()),
            origin: Some(self.origin),
            object: Some(self.object.clone()),
            aliases: self.aliases.iter().cloned().collect(),
            pointer_fields: self.pointer_fields.clone(),
            confidence: if self.typed {
                Confidence::Exact
            } else {
                Confidence::Approximate
            },
            source: if self.typed {
                TruthSource::Pdb
            } else {
                TruthSource::Map
            },
        }
    }
}

/// A PDB data symbol placed in the image.
struct Candidate<'a> {
    name: String,
    symbol: &'a DataSymbol,
    module: Option<&'a str>,
    size: u64,
}

/// The sources of the data truth (see the module documentation).
struct DataInputs<'a> {
    layout: &'a ImageLayout,
    map: &'a MapFile,
    types: &'a TypeTable,
    /// The program's object files, lowercase.
    objects: &'a BTreeSet<String>,
}

impl DataInputs<'_> {
    /// Every data object: the PDB data symbols of data sections (exact),
    /// and the MAP-only data symbols of writable sections (approximate),
    /// sorted by RVA, checked against the MAP and the section layout.
    fn objects(
        &self,
        symbols: &[(Option<String>, DataSymbol)],
    ) -> Result<Vec<DataItem>, IdentityError> {
        let map_data = self.map_data()?;
        let mut by_rva: BTreeMap<u64, Vec<Candidate<'_>>> = BTreeMap::new();
        for (module, symbol) in symbols {
            if symbol.segment == 0 {
                continue;
            }
            let name = match &symbol.procedure {
                Some(procedure) => format!("{procedure}::{}", symbol.name),
                None => symbol.name.clone(),
            };
            let section =
                self.layout
                    .section(symbol.segment)
                    .ok_or_else(|| IdentityError::BadSegment {
                        name: name.clone(),
                        segment: symbol.segment,
                    })?;
            if !section.is_data() {
                continue;
            }
            let rva = u64::from(section.virtual_address) + u64::from(symbol.offset);
            let size =
                self.types
                    .size_of(symbol.type_index)
                    .map_err(|error| IdentityError::DataType {
                        name: name.clone(),
                        error,
                    })?;
            by_rva.entry(rva).or_default().push(Candidate {
                name,
                symbol,
                module: module.as_deref(),
                size,
            });
        }

        let mut items = Vec::new();
        for (&rva, candidates) in &mut by_rva {
            // A module-stream record (which knows its module and scope)
            // names the object before a global-stream copy.
            candidates
                .sort_by(|a, b| (a.module.is_none(), &a.name).cmp(&(b.module.is_none(), &b.name)));
            let primary = &candidates[0];
            for other in candidates.iter().skip(1) {
                if other.size != primary.size {
                    return Err(IdentityError::DataSizeConflict {
                        rva,
                        first: primary.name.clone(),
                        first_size: primary.size,
                        second: other.name.clone(),
                        second_size: other.size,
                    });
                }
            }
            if primary.size == 0 {
                return Err(IdentityError::EmptyData {
                    name: primary.name.clone(),
                });
            }
            let Some(mapped) = map_data.get(&rva) else {
                return Err(IdentityError::DataNotInMap {
                    name: primary.name.clone(),
                    rva,
                });
            };
            self.check_forms(rva, mapped)?;
            let origin = one_origin(&primary.name, mapped)?;
            for candidate in candidates.iter() {
                if let Some(module) = candidate.module
                    && !origin_object_is(origin, module)
                {
                    return Err(IdentityError::DataOrigin {
                        name: candidate.name.clone(),
                        found: origin_text(origin),
                        expected: module.to_owned(),
                    });
                }
            }
            let pointer_fields = self
                .types
                .pointer_offsets(primary.symbol.type_index)
                .map_err(|error| IdentityError::DataType {
                    name: primary.name.clone(),
                    error,
                })?;
            if pointer_fields
                .last()
                .is_some_and(|last| last.saturating_add(SLOT_BYTES) > primary.size)
            {
                return Err(IdentityError::DataType {
                    name: primary.name.clone(),
                    error: PdbError::BadType("a pointer field leaves the object"),
                });
            }
            let mut aliases: BTreeSet<String> = candidates
                .iter()
                .map(|candidate| candidate.name.clone())
                .chain(mapped.iter().map(|symbol| symbol.name.clone()))
                .collect();
            aliases.remove(&primary.name);
            let names: Vec<&str> = std::iter::once(primary.name.as_str())
                .chain(aliases.iter().map(String::as_str))
                .collect();
            let section = self.section_of(rva, &primary.name)?;
            items.push(DataItem {
                name: primary.name.clone(),
                rva,
                size: primary.size,
                section: section.name.clone(),
                writable: section.is_writable_data(),
                origin: self.classify(&primary.name, origin, &names, true)?,
                object: origin_text(origin),
                aliases,
                pointer_fields,
                typed: true,
            });
        }

        // MAP-only objects of writable sections.
        for (&rva, mapped) in &map_data {
            if by_rva.contains_key(&rva) {
                continue;
            }
            let mut names: Vec<&str> = mapped.iter().map(|symbol| symbol.name.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            let name = names[0].to_owned();
            let section = self.section_of(rva, &name)?;
            if !section.is_writable_data() {
                continue;
            }
            self.check_forms(rva, mapped)?;
            let origin = one_origin(&name, mapped)?;
            items.push(DataItem {
                name: name.clone(),
                rva,
                size: 0,
                section: section.name.clone(),
                writable: true,
                origin: self.classify(&name, origin, &names, false)?,
                object: origin_text(origin),
                aliases: names[1..].iter().map(|alias| (*alias).to_owned()).collect(),
                pointer_fields: Vec::new(),
                typed: false,
            });
        }
        items.sort_by_key(|item| item.rva);
        self.place(&mut items)?;
        Ok(items)
    }

    /// Sizes the MAP-only objects and checks every object's place: inside
    /// its section and its MAP group; writable objects in RVA order, each
    /// ending at or before the next one.
    fn place(&self, items: &mut [DataItem]) -> Result<(), IdentityError> {
        // The start of the next writable object of the same section, for
        // each object, in one pass from the end.
        let mut next_start: Vec<Option<u64>> = vec![None; items.len()];
        let mut last: BTreeMap<&str, u64> = BTreeMap::new();
        for (index, item) in items.iter().enumerate().rev() {
            next_start[index] = last.get(item.section.as_str()).copied();
            if item.writable {
                last.insert(item.section.as_str(), item.rva);
            }
        }
        let mut names_at: BTreeMap<u64, String> = BTreeMap::new();
        for item in items.iter() {
            names_at
                .entry(item.rva)
                .or_insert_with(|| item.name.clone());
        }
        for index in 0..items.len() {
            let section = self.section_of(items[index].rva, &items[index].name)?;
            let offset = u32::try_from(items[index].rva - u64::from(section.virtual_address))
                .map_err(|_| IdentityError::TooMany("section offset"))?;
            let group = self.map.group_at(section.index, offset).ok_or_else(|| {
                IdentityError::DataNoGroup {
                    name: items[index].name.clone(),
                    rva: items[index].rva,
                }
            })?;
            let group_end = u64::from(section.virtual_address)
                + u64::from(group.offset)
                + u64::from(group.length);
            let next = next_start[index];
            let item = &mut items[index];
            if !item.typed {
                item.size = next.unwrap_or(group_end).min(group_end) - item.rva;
            }
            if item.end() > group_end {
                return Err(IdentityError::DataNoGroup {
                    name: item.name.clone(),
                    rva: item.rva,
                });
            }
            if !section.contains(item.rva, item.size) {
                return Err(IdentityError::DataOutsideSection {
                    name: item.name.clone(),
                    rva: item.rva,
                    size: item.size,
                    section: section.name.clone(),
                });
            }
            if item.writable
                && let Some(next) = next
                && item.end() > next
            {
                let second = names_at.get(&next).cloned().unwrap_or_default();
                return Err(IdentityError::DataOverlap {
                    first: item.name.clone(),
                    end: item.end(),
                    second,
                    rva: next,
                });
            }
        }
        Ok(())
    }

    /// Every pointer slot, with the object holding it.
    fn slots(
        &self,
        items: &[DataItem],
        relocations: &[Relocation],
    ) -> Result<Vec<PointerSlotTruth>, IdentityError> {
        let mut slots = Vec::with_capacity(relocations.len());
        for relocation in relocations {
            let rva = relocation.rva;
            let section =
                self.layout
                    .section_at(rva)
                    .ok_or(IdentityError::Layout(ImageError::BadSlot {
                        rva,
                        reason: "the slot is in no section",
                    }))?;
            if !section.is_data() {
                return Err(IdentityError::RelocationInCode {
                    rva,
                    section: section.name.clone(),
                });
            }
            let target = relocation.target_rva;
            let target_section = match self.layout.section_at(target) {
                Some(found) => Some(found.name.clone()),
                None if target < u64::from(self.layout.size_of_headers) => None,
                None => return Err(IdentityError::RelocationTarget { rva, target }),
            };
            // Objects are sorted and do not overlap within a section, so
            // the last one starting at or before the slot is the only
            // candidate.
            let holder = items
                .partition_point(|item| item.rva <= rva)
                .checked_sub(1)
                .map(|at| &items[at])
                .filter(|item| rva < item.end());
            if let Some(item) = holder {
                if rva.saturating_add(SLOT_BYTES) > item.end() {
                    return Err(IdentityError::RelocationStraddles {
                        rva,
                        object: item.name.clone(),
                    });
                }
                let offset = rva - item.rva;
                if item.typed && item.pointer_fields.binary_search(&offset).is_err() {
                    return Err(IdentityError::RelocationNotPointer {
                        rva,
                        object: item.name.clone(),
                        offset,
                    });
                }
            }
            slots.push(PointerSlotTruth {
                rva,
                size: SLOT_BYTES,
                target_rva: target,
                section: section.name.clone(),
                writable: section.is_writable_data(),
                target_section,
                object: holder.map(|item| item.name.clone()),
                origin: holder.map(|item| item.origin),
                confidence: Confidence::Exact,
                source: TruthSource::BaseRelocations,
            });
        }
        Ok(slots)
    }

    /// The MAP's non-function symbols of data sections, by their
    /// `section:offset` RVA.
    fn map_data(&self) -> Result<BTreeMap<u64, Vec<&MapSymbol>>, IdentityError> {
        let mut by_rva: BTreeMap<u64, Vec<&MapSymbol>> = BTreeMap::new();
        for symbol in &self.map.symbols {
            if symbol.function || symbol.section == 0 {
                continue;
            }
            let section =
                self.layout
                    .section(symbol.section)
                    .ok_or_else(|| IdentityError::BadSegment {
                        name: symbol.name.clone(),
                        segment: symbol.section,
                    })?;
            if !section.is_data() {
                continue;
            }
            let by_section = u64::from(section.virtual_address) + u64::from(symbol.offset);
            by_rva.entry(by_section).or_default().push(symbol);
        }
        Ok(by_rva)
    }

    /// Both MAP address forms of the symbols an object is taken from: the
    /// `Rva+Base` column minus the preferred base must equal the
    /// `section:offset` RVA they are filed under.
    fn check_forms(&self, rva: u64, symbols: &[&MapSymbol]) -> Result<(), IdentityError> {
        for symbol in symbols {
            let by_address = symbol.address.checked_sub(self.map.preferred_base);
            if by_address != Some(rva) {
                return Err(IdentityError::MapDataRva {
                    name: symbol.name.clone(),
                    by_section: rva,
                    by_address: by_address.unwrap_or(u64::MAX),
                });
            }
        }
        Ok(())
    }

    fn section_of(&self, rva: u64, name: &str) -> Result<&image::SectionInfo, IdentityError> {
        self.layout
            .section_at(rva)
            .ok_or_else(|| IdentityError::DataOutsideSection {
                name: name.to_owned(),
                rva,
                size: 0,
                section: String::new(),
            })
    }

    /// The [`DataOrigin`] of an object from its MAP origin and names.
    fn classify(
        &self,
        name: &str,
        origin: &Origin,
        names: &[&str],
        typed: bool,
    ) -> Result<DataOrigin, IdentityError> {
        match origin {
            Origin::Library { .. } => Ok(DataOrigin::Crt),
            Origin::Linker(_) => Ok(DataOrigin::Linker),
            Origin::Object(object) if self.objects.contains(&object.to_ascii_lowercase()) => Ok(
                if names.iter().any(|name| CRT_SUPPORT_DATA.contains(name)) {
                    DataOrigin::Crt
                } else if typed {
                    DataOrigin::Corpus
                } else if name.starts_with("$SG") {
                    DataOrigin::Literal
                } else {
                    DataOrigin::Compiler
                },
            ),
            Origin::Object(object) => Err(IdentityError::UnknownDataOrigin {
                name: name.to_owned(),
                object: object.clone(),
            }),
        }
    }
}

/// The one MAP origin of the symbols at one RVA.
fn one_origin<'a>(name: &str, symbols: &[&'a MapSymbol]) -> Result<&'a Origin, IdentityError> {
    let first = &symbols[0].origin;
    if let Some(other) = symbols.iter().find(|symbol| symbol.origin != *first) {
        return Err(IdentityError::DataOrigin {
            name: name.to_owned(),
            found: origin_text(&other.origin),
            expected: origin_text(first),
        });
    }
    Ok(first)
}

/// The `Lib:Object` text of a MAP origin.
fn origin_text(origin: &Origin) -> String {
    match origin {
        Origin::Object(object) | Origin::Linker(object) => object.clone(),
        Origin::Library { lib, member } => format!("{lib}:{member}"),
    }
}

/// Whether a MAP origin names the object file `module` (a PDB module's
/// file name): the object itself, or the library member.
fn origin_object_is(origin: &Origin, module: &str) -> bool {
    match origin {
        Origin::Object(object) => object.eq_ignore_ascii_case(module),
        Origin::Library { member, .. } => member.eq_ignore_ascii_case(module),
        Origin::Linker(_) => false,
    }
}

/// The MAP checks of one identity.
fn check_map(
    map: &MapFile,
    sections: &[Section],
    name: &str,
    object: &str,
    rva: u64,
) -> Result<(), IdentityError> {
    let publics: Vec<_> = map.publics(name).collect();
    if publics.len() != 1 {
        return Err(IdentityError::MapCount {
            name: name.to_owned(),
            count: publics.len(),
        });
    }
    let symbol = publics[0];
    match &symbol.origin {
        Origin::Object(found) if found.eq_ignore_ascii_case(object) => {}
        other => {
            return Err(IdentityError::MapOrigin {
                name: name.to_owned(),
                found: match other {
                    Origin::Object(found) | Origin::Linker(found) => found.clone(),
                    Origin::Library { lib, member } => format!("{lib}:{member}"),
                },
                expected: object.to_owned(),
            });
        }
    }
    if !symbol.function {
        return Err(IdentityError::MapNotFunction {
            name: name.to_owned(),
        });
    }
    // Both address forms, each on its own: a MAP whose `Rva+Base` and
    // `section:offset` disagree is refused even when one of them matches.
    let by_address = symbol.address.checked_sub(map.preferred_base);
    let by_section = section_rva(sections, symbol.section, symbol.offset);
    for (form, found) in [("Rva+Base", by_address), ("section:offset", by_section)] {
        if found != Some(rva) {
            return Err(IdentityError::MapRva {
                name: name.to_owned(),
                form,
                map: found.unwrap_or(u64::MAX),
                pdb: rva,
            });
        }
    }
    Ok(())
}

/// The line check of one identity (see the module documentation).
#[allow(clippy::too_many_arguments)]
fn check_line(
    pdb: &Pdb<'_>,
    debug: &ModuleDebug,
    procedure: &Procedure,
    name: &str,
    declared_path: &str,
    declared_line: u32,
    rule: LineRule,
    sources: &mut SourceCache,
) -> Result<LineCheck, IdentityError> {
    let no_lines = || IdentityError::NoLines {
        name: name.to_owned(),
    };
    let start = u64::from(procedure.offset);
    let end = start + u64::from(procedure.length);
    // The entry at the function's first byte: the last entry at or before
    // it, in a block of the same section that covers it.
    let mut first: Option<(u64, u32, u32)> = None;
    for block in &debug.lines {
        let block_start = u64::from(block.offset);
        let block_end = block_start + u64::from(block.code_size);
        if block.segment != procedure.segment || start < block_start || start >= block_end {
            continue;
        }
        for entry in &block.lines {
            let at = block_start + u64::from(entry.offset);
            if at <= start && first.is_none_or(|(best, _, _)| at > best) {
                first = Some((at, entry.line, block.file));
            }
        }
    }
    let (_, first_line, file) = first.ok_or_else(no_lines)?;
    let checksum = debug.checksums.get(&file).ok_or_else(no_lines)?;
    let recorded = pdb.name(checksum.name).map_err(IdentityError::Pdb)?;
    if !path_ends_with(&recorded, declared_path) {
        return Err(IdentityError::LineFile {
            name: name.to_owned(),
            found: recorded,
            declared: declared_path.to_owned(),
        });
    }
    let source = sources.get(declared_path)?;
    let checksum_check = if checksum.kind == CHECKSUM_SHA256 {
        if checksum.bytes != source.sha256 {
            return Err(IdentityError::Checksum {
                name: name.to_owned(),
                declared: declared_path.to_owned(),
            });
        }
        ChecksumCheck::Sha256Match
    } else {
        ChecksumCheck::NotSha256
    };
    let header_end = source
        .header_end(declared_line)
        .ok_or_else(|| IdentityError::Source {
            path: declared_path.to_owned(),
            reason: format!("no `{{` within {MAX_HEADER_LINES} lines of line {declared_line}"),
        })?;
    let in_header = (declared_line..=header_end).contains(&first_line);
    let class = if in_header {
        LineClass::Exact
    } else {
        // Every entry of this function in the declared file.
        let mut lowest = u32::MAX;
        for block in &debug.lines {
            if block.segment != procedure.segment || block.file != file {
                continue;
            }
            let block_start = u64::from(block.offset);
            for entry in &block.lines {
                let at = block_start + u64::from(entry.offset);
                if at >= start && at < end {
                    lowest = lowest.min(entry.line);
                }
            }
        }
        if rule == LineRule::Approximate && first_line > header_end && lowest >= declared_line {
            LineClass::Approximate
        } else {
            return Err(IdentityError::Line {
                name: name.to_owned(),
                found: first_line,
                start: declared_line,
                end: header_end,
            });
        }
    };
    Ok(LineCheck {
        declared: declared_line,
        header_end,
        first: first_line,
        class,
        checksum: checksum_check,
    })
}

/// Whether the recorded (absolute, possibly `..`-laden, `\`-separated)
/// path ends with the repository-relative `declared` path, compared
/// case-insensitively after lexical normalization.
pub fn path_ends_with(recorded: &str, declared: &str) -> bool {
    let mut parts: Vec<String> = Vec::new();
    for part in recorded.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_ascii_lowercase()),
        }
    }
    let wanted: Vec<String> = declared
        .split('/')
        .map(|part| part.to_ascii_lowercase())
        .collect();
    !wanted.is_empty() && parts.ends_with(&wanted)
}

/// A declared source file: its SHA-256 and lines.
struct SourceFile {
    sha256: Vec<u8>,
    lines: Vec<String>,
}

impl SourceFile {
    /// The 1-based line of the first `{` at or after `line`, searching at
    /// most [`MAX_HEADER_LINES`] lines.
    fn header_end(&self, line: u32) -> Option<u32> {
        let first = usize::try_from(line).ok()?.checked_sub(1)?;
        self.lines
            .iter()
            .enumerate()
            .skip(first)
            .take(MAX_HEADER_LINES)
            .find(|(_, text)| text.contains('{'))
            .and_then(|(index, _)| u32::try_from(index + 1).ok())
    }
}

/// Declared source files, each read once.
struct SourceCache {
    root: PathBuf,
    files: BTreeMap<String, SourceFile>,
}

impl SourceCache {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            files: BTreeMap::new(),
        }
    }

    fn get(&mut self, path: &str) -> Result<&SourceFile, IdentityError> {
        if !self.files.contains_key(path) {
            let refuse = |reason: String| IdentityError::Source {
                path: path.to_owned(),
                reason,
            };
            let resolved = paths::resolve_file(&self.root, path)
                .map_err(|problem| refuse(format!("{problem:?}")))?;
            let bytes = envelope::read_bounded(&resolved, MAX_SOURCE_BYTES)
                .map_err(|_| refuse("unreadable or larger than the limit".to_owned()))?;
            let digest = Sha256::digest(&bytes).to_vec();
            let lines = String::from_utf8_lossy(&bytes)
                .lines()
                .map(str::to_owned)
                .collect();
            self.files.insert(
                path.to_owned(),
                SourceFile {
                    sha256: digest,
                    lines,
                },
            );
        }
        self.files.get(path).ok_or_else(|| IdentityError::Source {
            path: path.to_owned(),
            reason: "not cached".to_owned(),
        })
    }
}

/// RVA of `section:offset` through the PE section table (1-based index).
fn section_rva(sections: &[Section], section: u16, offset: u32) -> Option<u64> {
    let index = usize::from(section).checked_sub(1)?;
    let header = sections.get(index)?;
    Some(u64::from(header.virtual_address) + u64::from(offset))
}

/// `ImageBase` of a PE32+ image (already accepted by [`Image::parse`]).
fn image_base(bytes: &[u8]) -> Option<u64> {
    let pe = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let at = pe.checked_add(24 + 24)?;
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// `(BeginAddress, EndAddress)` of every `.pdata` entry.
fn unwind_entries(bytes: &[u8], image: &Image<'_>) -> Result<Vec<(u64, u64)>, IdentityError> {
    let Some((rva, size)) = image
        .directory(3)
        .filter(|&(rva, size)| rva != 0 && size != 0)
    else {
        return Ok(Vec::new());
    };
    let count = size as usize / 12;
    if count > MAX_UNWIND_ENTRIES {
        return Err(IdentityError::TooMany(".pdata entries"));
    }
    let section = image
        .sections()
        .iter()
        .find(|section| {
            rva >= section.virtual_address
                && u64::from(rva) + u64::from(size)
                    <= u64::from(section.virtual_address) + u64::from(section.raw_size)
        })
        .ok_or(IdentityError::Image(PeError::BadRva("exception directory")))?;
    let start = section.raw_offset as usize + (rva - section.virtual_address) as usize;
    let data = bytes
        .get(start..start.saturating_add(count * 12))
        .ok_or(IdentityError::Image(PeError::BadRva("exception directory")))?;
    let (entries, _) = data.as_chunks::<12>();
    Ok(entries
        .iter()
        .map(|entry| {
            let begin = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let end = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
            (u64::from(begin), u64::from(end))
        })
        .collect())
}
