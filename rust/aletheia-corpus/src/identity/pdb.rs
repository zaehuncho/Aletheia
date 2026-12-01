//! A bounded reader for the parts of an MSVC PDB (MSF 7.00) the identity
//! extractor needs (corpus WP5): the stream directory, the PDB information
//! stream's `/names` entry, the `/names` string table, the DBI module list,
//! each module's CodeView symbols (procedures, separated code, and data
//! symbols) and C13 line and file-checksum subsections, the global symbol
//! record stream's data symbols ([`Pdb::global_data`]), and the TPI type
//! stream ([`Pdb::types`], read by [`super::tpi`]).
//!
//! The format is the one LLVM documents for its PDB reader and writer
//! (`llvm/docs/PDB/{MsfFile,PdbStream,DbiStream,ModiStream,
//! StringTable}.rst` and `llvm/docs/PDB/CodeViewSymbols.rst`), which follows
//! Microsoft's published `microsoft-pdb` headers (`cvinfo.h`, `dbicommon.h`).
//! This is not aletheia-core's PDB code: the corpus stays independent of the
//! engine it scores.
//!
//! Every offset, count, and size taken from the file is checked before use;
//! the stream directory, each stream, the module list, the symbol records,
//! and the line tables have fixed limits; names are bounded; malformed input
//! returns a [`PdbError`], never a panic. Nothing here recurses.
//!
//! The per-part limits alone would still let a small hostile file cost far
//! more than its size: thousands of DBI modules can name one large stream,
//! or distinct streams can list the same blocks, and each
//! [`Pdb::module_debug`] call rebuilds its stream. So a [`Pdb`] also has an
//! **aggregate budget** ([`PdbLimits`]) over every `module_debug` call made
//! on it, checked before a stream is assembled and before its records are
//! returned:
//!
//! - no two DBI modules may name the same symbol stream
//!   ([`PdbError::SharedStream`], refused by [`Pdb::parse`]);
//! - the module stream bytes assembled by all calls together may not exceed
//!   the file's length (a well-formed MSF gives each block to at most one
//!   stream, so its module streams together are never larger than the
//!   file), nor [`MAX_TOTAL_MODULE_STREAM_BYTES`];
//! - at most [`MAX_MODULE_STREAM_READS`] module streams are read;
//! - at most [`MAX_TOTAL_PROCEDURES`] procedure, separated-code, and data
//!   symbol records, [`MAX_TOTAL_LINES`] line entries, and
//!   [`MAX_TOTAL_FILE_CHECKSUMS`] file checksums are returned in all.
//!
//! A call that would exceed the budget returns [`PdbError::TooMany`], and
//! what it was charged stays spent: reading a module again costs it again.
//!
//! The global symbol record stream and the TPI stream are single streams,
//! each read whole by its own call ([`Pdb::global_data`], [`Pdb::types`]):
//! either is refused before it is assembled when it is larger than the file
//! (a well-formed MSF stores each stream's blocks once) or than
//! [`MAX_STREAM_BYTES`], and their record counts have their own limits
//! ([`MAX_GLOBAL_SYMBOL_RECORDS`], [`super::tpi::MAX_TYPE_RECORDS`]).

use std::cell::Cell;
use std::collections::BTreeMap;

use serde::Serialize;
use thiserror::Error;

/// Largest PDB file accepted, in bytes.
pub const MAX_PDB_BYTES: usize = 256 * 1024 * 1024;
/// Largest single stream assembled, in bytes.
pub const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;
/// Most streams in the directory.
pub const MAX_STREAMS: usize = 65_535;
/// Most DBI modules read.
pub const MAX_MODULES: usize = 16_384;
/// Most symbol records read from one module.
pub const MAX_SYMBOLS_PER_MODULE: usize = 1_000_000;
/// Most line entries read from one module.
pub const MAX_LINES_PER_MODULE: usize = 4_000_000;
/// Longest symbol, module, or file name read, in bytes.
pub const MAX_NAME_BYTES: usize = 4096;
/// Default aggregate limit on module stream bytes assembled by all
/// [`Pdb::module_debug`] calls on one [`Pdb`]; the file's length is a
/// second, usually tighter, limit.
pub const MAX_TOTAL_MODULE_STREAM_BYTES: usize = MAX_PDB_BYTES;
/// Default aggregate limit on module streams read (one per call on a module
/// that has a stream) on one [`Pdb`].
pub const MAX_MODULE_STREAM_READS: usize = MAX_MODULES;
/// Default aggregate limit on procedure and separated-code records returned.
pub const MAX_TOTAL_PROCEDURES: usize = MAX_SYMBOLS_PER_MODULE;
/// Default aggregate limit on line entries returned.
pub const MAX_TOTAL_LINES: usize = MAX_LINES_PER_MODULE;
/// Default aggregate limit on file checksum entries returned.
pub const MAX_TOTAL_FILE_CHECKSUMS: usize = 1_000_000;
/// Most records read from the global symbol record stream.
pub const MAX_GLOBAL_SYMBOL_RECORDS: usize = 1_000_000;

const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const PDB_INFO_STREAM: usize = 1;
const TPI_STREAM: usize = 2;
const DBI_STREAM: usize = 3;
const NIL_STREAM: u32 = u32::MAX;
const NIL_STREAM_INDEX: u16 = u16::MAX;
const DBI_SIGNATURE: i32 = -1;
const DBI_VERSIONS: [u32; 2] = [19_990_903, 20_091_201];
const NAMES_SIGNATURE: u32 = 0xEFFE_EFFE;
const CV_SIGNATURE_C13: u32 = 4;
const MODULE_FIXED_BYTES: usize = 64;

/// `S_LPROC32`, `S_GPROC32`, `S_LPROC32_ID`, `S_GPROC32_ID`, `S_SEPCODE`.
const S_LPROC32: u16 = 0x110f;
const S_GPROC32: u16 = 0x1110;
const S_LPROC32_ID: u16 = 0x1146;
const S_GPROC32_ID: u16 = 0x1147;
const S_SEPCODE: u16 = 0x1132;
/// `S_LDATA32`, `S_GDATA32`: file-static (or function-static) and external
/// data.
const S_LDATA32: u16 = 0x110c;
const S_GDATA32: u16 = 0x110d;
/// Records that open a scope closed by `S_END`, `S_PROC_ID_END`, or
/// `S_INLINESITE_END`: the procedures and `S_SEPCODE` above, `S_THUNK32`,
/// `S_BLOCK32`, `S_WITH32`, `S_INLINESITE`, `S_INLINESITE2`.
const SCOPE_OPENERS: [u16; 10] = [
    S_LPROC32,
    S_GPROC32,
    S_LPROC32_ID,
    S_GPROC32_ID,
    S_SEPCODE,
    0x1102,
    0x1103,
    0x1104,
    0x114d,
    0x115d,
];
/// `S_END`, `S_PROC_ID_END`, `S_INLINESITE_END`.
const SCOPE_CLOSERS: [u16; 3] = [0x0006, 0x114f, 0x114e];
/// `DEBUG_S_LINES`, `DEBUG_S_FILECHKSMS`; the high bit marks a subsection
/// to ignore.
const DEBUG_S_LINES: u32 = 0xf2;
const DEBUG_S_FILECHKSMS: u32 = 0xf4;
const DEBUG_S_IGNORE: u32 = 0x8000_0000;
const CV_LINES_HAVE_COLUMNS: u16 = 1;
/// Line numbers MSVC writes for hidden code.
const HIDDEN_LINES: [u32; 2] = [0x00fe_efee, 0x00f0_0f00];

/// Why a PDB was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PdbError {
    #[error("PDB larger than {MAX_PDB_BYTES} bytes")]
    TooLarge,
    #[error("not an MSF 7.00 file")]
    BadMagic,
    #[error("bad MSF superblock: {0}")]
    BadSuperblock(&'static str),
    #[error("truncated {0}")]
    Truncated(&'static str),
    #[error("block index out of range in {0}")]
    BadBlock(&'static str),
    #[error("stream {0} is missing or nil")]
    MissingStream(usize),
    #[error("more than the limit of {0}")]
    TooMany(&'static str),
    #[error("unsupported {0}")]
    Unsupported(&'static str),
    #[error("{0} is not a bounded UTF-8 name")]
    BadName(&'static str),
    #[error("{0} points outside its table")]
    BadOffset(&'static str),
    #[error("stream {0} is named by more than one DBI module")]
    SharedStream(usize),
    #[error("bad type record: {0}")]
    BadType(&'static str),
}

impl PdbError {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::BadMagic => "bad_magic",
            Self::BadSuperblock(_) => "bad_superblock",
            Self::Truncated(_) => "truncated",
            Self::BadBlock(_) => "bad_block",
            Self::MissingStream(_) => "missing_stream",
            Self::TooMany(_) => "too_many",
            Self::Unsupported(_) => "unsupported",
            Self::BadName(_) => "bad_name",
            Self::BadOffset(_) => "bad_offset",
            Self::SharedStream(_) => "shared_stream",
            Self::BadType(_) => "bad_type",
        }
    }
}

/// One stream of the directory: its size and blocks.
#[derive(Debug, Clone)]
struct StreamEntry {
    size: usize,
    blocks: Vec<u32>,
}

/// An MSF container over borrowed bytes.
#[derive(Debug, Clone)]
pub struct Msf<'a> {
    bytes: &'a [u8],
    block_size: usize,
    streams: Vec<Option<StreamEntry>>,
}

/// The container limits of [`Msf::parse_bounded`]: the largest file and
/// the largest single stream accepted. [`Msf::parse`] uses
/// [`MsfLimits::CORPUS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsfLimits {
    pub file_bytes: usize,
    pub stream_bytes: usize,
}

impl MsfLimits {
    /// [`MAX_PDB_BYTES`] and [`MAX_STREAM_BYTES`]: the corpus PDBs.
    pub const CORPUS: Self = Self {
        file_bytes: MAX_PDB_BYTES,
        stream_bytes: MAX_STREAM_BYTES,
    };
}

impl<'a> Msf<'a> {
    /// Parses the superblock and the stream directory.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PdbError> {
        Self::parse_bounded(bytes, MsfLimits::CORPUS)
    }

    /// [`Msf::parse`] with explicit container limits (the scorer's own
    /// debug PDB, which is larger than any corpus PDB; corpus WP8).
    pub fn parse_bounded(bytes: &'a [u8], limits: MsfLimits) -> Result<Self, PdbError> {
        if bytes.len() > limits.file_bytes {
            return Err(PdbError::TooLarge);
        }
        if bytes.get(..32) != Some(MSF_MAGIC.as_slice()) {
            return Err(PdbError::BadMagic);
        }
        let field = |offset| u32_at(bytes, offset).ok_or(PdbError::Truncated("superblock"));
        let block_size = field(32)? as usize;
        let block_count = field(40)? as usize;
        let directory_bytes = field(44)? as usize;
        let block_map = field(52)? as usize;
        if !matches!(block_size, 512 | 1024 | 2048 | 4096) {
            return Err(PdbError::BadSuperblock("block size"));
        }
        if block_count
            .checked_mul(block_size)
            .is_none_or(|total| total > bytes.len())
        {
            return Err(PdbError::BadSuperblock("block count exceeds the file"));
        }
        if directory_bytes > limits.stream_bytes {
            return Err(PdbError::TooMany("directory bytes"));
        }
        let directory_blocks = directory_bytes.div_ceil(block_size);
        if directory_blocks * 4 > block_size {
            return Err(PdbError::Unsupported(
                "directory block map larger than one block",
            ));
        }
        if block_map >= block_count {
            return Err(PdbError::BadBlock("block map address"));
        }
        let mut blocks = Vec::with_capacity(directory_blocks);
        for index in 0..directory_blocks {
            let block = u32_at(bytes, block_map * block_size + index * 4)
                .ok_or(PdbError::Truncated("directory block map"))?;
            if block as usize >= block_count {
                return Err(PdbError::BadBlock("directory"));
            }
            blocks.push(block);
        }
        let mut msf = Self {
            bytes,
            block_size,
            streams: Vec::new(),
        };
        let directory = msf.assemble(
            &StreamEntry {
                size: directory_bytes,
                blocks,
            },
            "directory",
        )?;
        let stream_count = u32_at(&directory, 0).ok_or(PdbError::Truncated("directory"))? as usize;
        if stream_count > MAX_STREAMS {
            return Err(PdbError::TooMany("streams"));
        }
        let sizes_end = 4 + stream_count * 4;
        if sizes_end > directory.len() {
            return Err(PdbError::Truncated("directory stream sizes"));
        }
        let mut at = sizes_end;
        let mut streams = Vec::with_capacity(stream_count);
        for index in 0..stream_count {
            let size = u32_at(&directory, 4 + index * 4).ok_or(PdbError::Truncated("directory"))?;
            if size == NIL_STREAM {
                streams.push(None);
                continue;
            }
            let size = size as usize;
            if size > limits.stream_bytes {
                return Err(PdbError::TooMany("stream bytes"));
            }
            let count = size.div_ceil(block_size);
            if at + count * 4 > directory.len() {
                return Err(PdbError::Truncated("directory block lists"));
            }
            let mut blocks = Vec::with_capacity(count);
            for slot in 0..count {
                let block = u32_at(&directory, at + slot * 4)
                    .ok_or(PdbError::Truncated("directory block lists"))?;
                if block as usize >= block_count {
                    return Err(PdbError::BadBlock("stream"));
                }
                blocks.push(block);
            }
            at += count * 4;
            streams.push(Some(StreamEntry { size, blocks }));
        }
        msf.streams = streams;
        Ok(msf)
    }

    /// Number of entries in the stream directory.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// The bytes of stream `index`, or [`PdbError::MissingStream`] when it
    /// is absent or nil.
    pub fn stream(&self, index: usize) -> Result<Vec<u8>, PdbError> {
        self.assemble(self.entry(index)?, "stream")
    }

    /// The size in bytes of stream `index`, without assembling it.
    pub fn stream_size(&self, index: usize) -> Result<usize, PdbError> {
        self.entry(index).map(|entry| entry.size)
    }

    /// Length of the whole file in bytes.
    pub fn file_len(&self) -> usize {
        self.bytes.len()
    }

    fn entry(&self, index: usize) -> Result<&StreamEntry, PdbError> {
        self.streams
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(PdbError::MissingStream(index))
    }

    fn assemble(&self, entry: &StreamEntry, what: &'static str) -> Result<Vec<u8>, PdbError> {
        let mut data = Vec::with_capacity(entry.size);
        for &block in &entry.blocks {
            let start = block as usize * self.block_size;
            let take = (entry.size - data.len()).min(self.block_size);
            let chunk = self
                .bytes
                .get(start..start + take)
                .ok_or(PdbError::Truncated(what))?;
            data.extend_from_slice(chunk);
        }
        if data.len() != entry.size {
            return Err(PdbError::Truncated(what));
        }
        Ok(data)
    }
}

/// One DBI module (one object file or import library member).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// The module name: the object path for a compiled object.
    pub name: String,
    /// The object or library file name.
    pub object: String,
    symbol_stream: Option<usize>,
    symbol_bytes: usize,
    c11_bytes: usize,
    c13_bytes: usize,
}

impl Module {
    /// The last path component of [`Module::name`] (after `\` or `/`).
    pub fn file_name(&self) -> &str {
        self.name.rsplit(['\\', '/']).next().unwrap_or(&self.name)
    }
}

/// A procedure symbol (`S_GPROC32`, `S_LPROC32`, and their `_ID` forms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Procedure {
    pub name: String,
    /// `S_GPROC32*` (external linkage) rather than `S_LPROC32*`.
    pub global: bool,
    /// 1-based section index.
    pub segment: u16,
    pub offset: u32,
    pub length: u32,
    /// `S_SEPCODE` blocks whose parent is this procedure, as
    /// `(segment, offset, length)`.
    pub separated: Vec<(u16, u32, u32)>,
}

/// A data symbol (`S_GDATA32`, `S_LDATA32`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSymbol {
    pub name: String,
    /// `S_GDATA32` (external linkage) rather than `S_LDATA32`.
    pub global: bool,
    /// 1-based section index (0 for an absolute symbol).
    pub segment: u16,
    pub offset: u32,
    /// Its TPI type index.
    pub type_index: u32,
    /// The procedure whose scope holds the record: a function-local static.
    pub procedure: Option<String>,
}

/// One line entry: code offset (relative to its block's start) and line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineEntry {
    pub offset: u32,
    pub line: u32,
}

/// One file block of a `DEBUG_S_LINES` subsection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineBlock {
    pub segment: u16,
    /// Start of the contribution the offsets are relative to.
    pub offset: u32,
    pub code_size: u32,
    /// Offset of the file's entry in the module's checksum subsection.
    pub file: u32,
    pub lines: Vec<LineEntry>,
}

/// One `DEBUG_S_FILECHKSMS` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChecksum {
    /// Offset of the file name in the `/names` string table.
    pub name: u32,
    /// `CV_SourceChksum_t`: 1 MD5, 2 SHA-1, 3 SHA-256.
    pub kind: u8,
    pub bytes: Vec<u8>,
}

/// `CHKSUM_TYPE_SHA_256`.
pub const CHECKSUM_SHA256: u8 = 3;

/// The PDB information stream's identity fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdbInfo {
    pub signature: u32,
    pub age: u32,
    /// The GUID bytes in file order.
    pub guid: [u8; 16],
}

/// The symbols and line tables of one module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleDebug {
    pub procedures: Vec<Procedure>,
    /// Data symbols of the module's symbol records.
    pub data: Vec<DataSymbol>,
    pub lines: Vec<LineBlock>,
    /// Keyed by the entry's offset in the checksum subsection.
    pub checksums: BTreeMap<u32, FileChecksum>,
}

/// The aggregate budget of one [`Pdb`] over all its
/// [`Pdb::module_debug`] calls (see the module documentation). The same
/// type reports what has been spent ([`Pdb::spent`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PdbLimits {
    /// Module stream bytes assembled; the file's length also applies.
    pub module_stream_bytes: usize,
    /// Module streams read.
    pub module_stream_reads: usize,
    /// Procedure, separated-code, and data symbol records returned.
    pub procedures: usize,
    /// Line entries returned.
    pub line_entries: usize,
    /// File checksum entries returned.
    pub file_checksums: usize,
}

impl PdbLimits {
    /// Nothing spent.
    pub const ZERO: Self = Self {
        module_stream_bytes: 0,
        module_stream_reads: 0,
        procedures: 0,
        line_entries: 0,
        file_checksums: 0,
    };
}

impl Default for PdbLimits {
    fn default() -> Self {
        Self {
            module_stream_bytes: MAX_TOTAL_MODULE_STREAM_BYTES,
            module_stream_reads: MAX_MODULE_STREAM_READS,
            procedures: MAX_TOTAL_PROCEDURES,
            line_entries: MAX_TOTAL_LINES,
            file_checksums: MAX_TOTAL_FILE_CHECKSUMS,
        }
    }
}

/// The parsed PDB: module list, `/names`, and access to module debug data
/// under one aggregate budget.
#[derive(Debug, Clone)]
pub struct Pdb<'a> {
    msf: Msf<'a>,
    modules: Vec<Module>,
    /// The DBI header's symbol record stream (global symbols).
    symbol_records: Option<usize>,
    names: Vec<u8>,
    limits: PdbLimits,
    spent: Cell<PdbLimits>,
}

impl<'a> Pdb<'a> {
    /// Parses the MSF container, the PDB information stream's named stream
    /// map, the `/names` table, and the DBI module list, with the default
    /// [`PdbLimits`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PdbError> {
        Self::parse_with_limits(bytes, PdbLimits::default())
    }

    /// [`Pdb::parse`] with an explicit aggregate budget.
    pub fn parse_with_limits(bytes: &'a [u8], limits: PdbLimits) -> Result<Self, PdbError> {
        Self::parse_bounded(bytes, MsfLimits::CORPUS, limits)
    }

    /// [`Pdb::parse_with_limits`] with explicit container limits.
    pub fn parse_bounded(
        bytes: &'a [u8],
        container: MsfLimits,
        limits: PdbLimits,
    ) -> Result<Self, PdbError> {
        let msf = Msf::parse_bounded(bytes, container)?;
        let info = msf.stream(PDB_INFO_STREAM)?;
        let names = match named_stream(&info, "/names")? {
            Some(index) => parse_names(&msf.stream(index)?)?,
            None => Vec::new(),
        };
        let dbi = msf.stream(DBI_STREAM)?;
        let modules = parse_modules(&dbi, msf.stream_count())?;
        let symbol_records = match u16_at(&dbi, 20) {
            Some(NIL_STREAM_INDEX) => None,
            Some(index) => Some(usize::from(index)),
            None => return Err(PdbError::Truncated("DBI header")),
        };
        Ok(Self {
            msf,
            modules,
            symbol_records,
            names,
            limits,
            spent: Cell::new(PdbLimits::ZERO),
        })
    }

    /// The aggregate budget.
    pub fn limits(&self) -> PdbLimits {
        self.limits
    }

    /// What the `module_debug` calls so far have been charged.
    pub fn spent(&self) -> PdbLimits {
        self.spent.get()
    }

    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    /// The `/names` string at `offset`.
    pub fn name(&self, offset: u32) -> Result<String, PdbError> {
        let start = offset as usize;
        if start >= self.names.len() {
            return Err(PdbError::BadOffset("/names string"));
        }
        c_string(&self.names, start, "/names string").map(|(name, _)| name)
    }

    /// The PDB information stream's signature, age, and GUID (the values a
    /// linked image's CodeView `RSDS` record names).
    pub fn info(&self) -> Result<PdbInfo, PdbError> {
        let info = self.msf.stream(PDB_INFO_STREAM)?;
        let signature = u32_at(&info, 4).ok_or(PdbError::Truncated("PDB information"))?;
        let age = u32_at(&info, 8).ok_or(PdbError::Truncated("PDB information"))?;
        let guid: [u8; 16] = info
            .get(12..28)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(PdbError::Truncated("PDB information"))?;
        Ok(PdbInfo {
            signature,
            age,
            guid,
        })
    }

    /// Only the `DEBUG_S_FILECHKSMS` entries of `module` (its symbols and
    /// line tables are not parsed). Charged to the aggregate budget as
    /// [`Pdb::module_debug`] is: one read and the stream's size before the
    /// stream is assembled, the checksums it holds after.
    pub fn module_checksums(
        &self,
        module: &Module,
    ) -> Result<BTreeMap<u32, FileChecksum>, PdbError> {
        let Some(index) = module.symbol_stream else {
            return Ok(BTreeMap::new());
        };
        let size = self.msf.stream_size(index)?;
        let mut spent = self.spent.get();
        spent.module_stream_reads = spent.module_stream_reads.saturating_add(1);
        spent.module_stream_bytes = spent.module_stream_bytes.saturating_add(size);
        self.spent.set(spent);
        if spent.module_stream_reads > self.limits.module_stream_reads {
            return Err(PdbError::TooMany("module stream reads in all modules"));
        }
        if spent.module_stream_bytes > self.limits.module_stream_bytes.min(self.msf.file_len()) {
            return Err(PdbError::TooMany("module stream bytes in all modules"));
        }
        let stream = self.msf.stream(index)?;
        let c13_start = module
            .symbol_bytes
            .checked_add(module.c11_bytes)
            .ok_or(PdbError::Truncated("module stream"))?;
        let c13_end = c13_start
            .checked_add(module.c13_bytes)
            .ok_or(PdbError::Truncated("module stream"))?;
        let data = stream
            .get(c13_start..c13_end)
            .ok_or(PdbError::Truncated("module stream"))?;
        let mut checksums = BTreeMap::new();
        let mut at = 0usize;
        while at + 8 <= data.len() {
            let kind = u32_at(data, at).ok_or(PdbError::Truncated("subsection"))?;
            let length = u32_at(data, at + 4).ok_or(PdbError::Truncated("subsection"))? as usize;
            let body = data
                .get(at + 8..(at + 8).saturating_add(length))
                .ok_or(PdbError::Truncated("subsection"))?;
            if kind == DEBUG_S_FILECHKSMS {
                parse_checksums(body, &mut checksums)?;
            }
            at = (at + 8 + length).next_multiple_of(4);
        }
        let mut spent = self.spent.get();
        spent.file_checksums = spent.file_checksums.saturating_add(checksums.len());
        self.spent.set(spent);
        if spent.file_checksums > self.limits.file_checksums {
            return Err(PdbError::TooMany("file checksums in all modules"));
        }
        Ok(checksums)
    }

    /// The procedures and line tables of `module`. A module without a
    /// symbol stream has none and costs nothing. Any other call is charged
    /// to the aggregate budget: one read and the stream's size before the
    /// stream is assembled, the records it holds after it is parsed. A call
    /// that takes the total over a limit returns [`PdbError::TooMany`].
    pub fn module_debug(&self, module: &Module) -> Result<ModuleDebug, PdbError> {
        let Some(index) = module.symbol_stream else {
            return Ok(ModuleDebug::default());
        };
        let size = self.msf.stream_size(index)?;
        let mut spent = self.spent.get();
        spent.module_stream_reads = spent.module_stream_reads.saturating_add(1);
        spent.module_stream_bytes = spent.module_stream_bytes.saturating_add(size);
        self.spent.set(spent);
        if spent.module_stream_reads > self.limits.module_stream_reads {
            return Err(PdbError::TooMany("module stream reads in all modules"));
        }
        if spent.module_stream_bytes > self.limits.module_stream_bytes.min(self.msf.file_len()) {
            return Err(PdbError::TooMany("module stream bytes in all modules"));
        }
        let debug = self.read_module(module, index)?;
        let mut spent = self.spent.get();
        for procedure in &debug.procedures {
            spent.procedures = spent
                .procedures
                .saturating_add(1)
                .saturating_add(procedure.separated.len());
        }
        spent.procedures = spent.procedures.saturating_add(debug.data.len());
        for block in &debug.lines {
            spent.line_entries = spent.line_entries.saturating_add(block.lines.len());
        }
        spent.file_checksums = spent.file_checksums.saturating_add(debug.checksums.len());
        self.spent.set(spent);
        if spent.procedures > self.limits.procedures {
            return Err(PdbError::TooMany("procedures in all modules"));
        }
        if spent.line_entries > self.limits.line_entries {
            return Err(PdbError::TooMany("line entries in all modules"));
        }
        if spent.file_checksums > self.limits.file_checksums {
            return Err(PdbError::TooMany("file checksums in all modules"));
        }
        Ok(debug)
    }

    /// Assembles and parses one module stream (no budget).
    fn read_module(&self, module: &Module, index: usize) -> Result<ModuleDebug, PdbError> {
        let stream = self.msf.stream(index)?;
        let symbols_end = module.symbol_bytes;
        let c13_start = symbols_end
            .checked_add(module.c11_bytes)
            .ok_or(PdbError::Truncated("module stream"))?;
        let c13_end = c13_start
            .checked_add(module.c13_bytes)
            .ok_or(PdbError::Truncated("module stream"))?;
        if c13_end > stream.len() {
            return Err(PdbError::Truncated("module stream"));
        }
        let mut debug = ModuleDebug::default();
        if symbols_end >= 4 {
            if u32_at(&stream, 0) != Some(CV_SIGNATURE_C13) {
                return Err(PdbError::Unsupported("module symbol signature"));
            }
            (debug.procedures, debug.data) = parse_symbols(&stream[..symbols_end])?;
        }
        parse_c13(&stream[c13_start..c13_end], &mut debug)?;
        Ok(debug)
    }

    /// The data symbols (`S_GDATA32`, `S_LDATA32`) of the global symbol
    /// record stream, in stream order. A PDB whose DBI names no such
    /// stream has none. The stream is refused when it is larger than the
    /// file (see the module documentation).
    pub fn global_data(&self) -> Result<Vec<DataSymbol>, PdbError> {
        let Some(index) = self.symbol_records else {
            return Ok(Vec::new());
        };
        let stream = self.whole_stream(index, "symbol record stream bytes")?;
        let mut data = Vec::new();
        for_each_record(&stream, 0, MAX_GLOBAL_SYMBOL_RECORDS, |kind, record, _| {
            if matches!(kind, S_GDATA32 | S_LDATA32) {
                data.push(data_symbol(kind, record, None)?);
            }
            Ok(())
        })?;
        Ok(data)
    }

    /// The TPI type stream (stream 2), refused when it is larger than the
    /// file.
    pub fn types(&self) -> Result<super::tpi::TypeTable, PdbError> {
        let stream = self.whole_stream(TPI_STREAM, "TPI stream bytes")?;
        super::tpi::TypeTable::parse(&stream)
    }

    /// Stream `index`, refused before it is assembled when its size is
    /// above the file's length or [`MAX_STREAM_BYTES`].
    fn whole_stream(&self, index: usize, what: &'static str) -> Result<Vec<u8>, PdbError> {
        let size = self.msf.stream_size(index)?;
        if size > self.msf.file_len() || size > MAX_STREAM_BYTES {
            return Err(PdbError::TooMany(what));
        }
        self.msf.stream(index)
    }
}

/// Calls `visit(kind, body, offset)` for each CodeView symbol record of
/// `symbols` from `start`, at most `limit` records.
fn for_each_record(
    symbols: &[u8],
    start: usize,
    limit: usize,
    mut visit: impl FnMut(u16, &[u8], usize) -> Result<(), PdbError>,
) -> Result<(), PdbError> {
    let mut at = start;
    let mut records = 0usize;
    while at + 4 <= symbols.len() {
        records += 1;
        if records > limit {
            return Err(PdbError::TooMany("symbol records"));
        }
        let length = usize::from(u16_at(symbols, at).ok_or(PdbError::Truncated("symbol"))?);
        let kind = u16_at(symbols, at + 2).ok_or(PdbError::Truncated("symbol"))?;
        if length < 2 {
            return Err(PdbError::Truncated("symbol record length"));
        }
        let end = at + 2 + length;
        let record = symbols
            .get(at + 4..end)
            .ok_or(PdbError::Truncated("symbol record"))?;
        visit(kind, record, at)?;
        at = end;
    }
    Ok(())
}

/// An `S_GDATA32` or `S_LDATA32` record: TypeIndex, Offset, Segment, Name.
fn data_symbol(
    kind: u16,
    record: &[u8],
    procedure: Option<String>,
) -> Result<DataSymbol, PdbError> {
    let type_index = u32_at(record, 0).ok_or(PdbError::Truncated("data symbol"))?;
    let offset = u32_at(record, 4).ok_or(PdbError::Truncated("data symbol"))?;
    let segment = u16_at(record, 8).ok_or(PdbError::Truncated("data symbol"))?;
    let (name, _) = c_string(record, 10, "data symbol name")?;
    Ok(DataSymbol {
        name,
        global: kind == S_GDATA32,
        segment,
        offset,
        type_index,
        procedure,
    })
}

/// The stream index stored under `wanted` in the PDB information stream's
/// named stream map.
fn named_stream(info: &[u8], wanted: &str) -> Result<Option<usize>, PdbError> {
    // Version, Signature, Age, then a 16-byte GUID.
    let mut at = 28;
    let strings_size = u32_at(info, at).ok_or(PdbError::Truncated("named stream map"))? as usize;
    at += 4;
    let strings = info
        .get(at..at.saturating_add(strings_size))
        .ok_or(PdbError::Truncated("named stream map strings"))?;
    at += strings_size;
    let size = u32_at(info, at).ok_or(PdbError::Truncated("named stream map"))? as usize;
    let capacity = u32_at(info, at + 4).ok_or(PdbError::Truncated("named stream map"))? as usize;
    at += 8;
    if size > capacity || capacity > MAX_STREAMS {
        return Err(PdbError::TooMany("named streams"));
    }
    // Present and deleted bit vectors: a word count, then the words.
    for _ in 0..2 {
        let words =
            u32_at(info, at).ok_or(PdbError::Truncated("named stream bit vector"))? as usize;
        if words > capacity.div_ceil(32) + 1 {
            return Err(PdbError::TooMany("named stream bit vector words"));
        }
        at += 4 + words * 4;
    }
    for entry in 0..size {
        let key = u32_at(info, at + entry * 8).ok_or(PdbError::Truncated("named stream map"))?;
        let value =
            u32_at(info, at + entry * 8 + 4).ok_or(PdbError::Truncated("named stream map"))?;
        if key as usize >= strings.len() {
            return Err(PdbError::BadOffset("named stream key"));
        }
        let (name, _) = c_string(strings, key as usize, "named stream name")?;
        if name == wanted {
            return Ok(Some(value as usize));
        }
    }
    Ok(None)
}

/// The string buffer of a `/names` stream.
fn parse_names(stream: &[u8]) -> Result<Vec<u8>, PdbError> {
    if u32_at(stream, 0) != Some(NAMES_SIGNATURE) {
        return Err(PdbError::Unsupported("/names signature"));
    }
    let size = u32_at(stream, 8).ok_or(PdbError::Truncated("/names header"))? as usize;
    stream
        .get(12..12usize.saturating_add(size))
        .map(<[u8]>::to_vec)
        .ok_or(PdbError::Truncated("/names buffer"))
}

/// The module information substream of the DBI stream.
fn parse_modules(dbi: &[u8], stream_count: usize) -> Result<Vec<Module>, PdbError> {
    if dbi.len() < 64 {
        return Err(PdbError::Truncated("DBI header"));
    }
    if i32_at(dbi, 0) != Some(DBI_SIGNATURE) {
        return Err(PdbError::Unsupported("DBI signature"));
    }
    if !u32_at(dbi, 4).is_some_and(|version| DBI_VERSIONS.contains(&version)) {
        return Err(PdbError::Unsupported("DBI version"));
    }
    let info_size = i32_at(dbi, 24).ok_or(PdbError::Truncated("DBI header"))?;
    let info_size = usize::try_from(info_size).map_err(|_| PdbError::Truncated("DBI header"))?;
    let info = dbi
        .get(64..64usize.saturating_add(info_size))
        .ok_or(PdbError::Truncated("DBI module information"))?;
    let mut modules = Vec::new();
    // The streams some module already names: one named twice would be
    // rebuilt once per module (see the module documentation).
    let mut named = vec![false; stream_count];
    let mut at = 0usize;
    while at + MODULE_FIXED_BYTES <= info.len() {
        if modules.len() >= MAX_MODULES {
            return Err(PdbError::TooMany("modules"));
        }
        let field32 = |offset| u32_at(info, at + offset).ok_or(PdbError::Truncated("module"));
        let stream = u16_at(info, at + 34).ok_or(PdbError::Truncated("module"))?;
        let symbol_bytes = field32(36)? as usize;
        let c11_bytes = field32(40)? as usize;
        let c13_bytes = field32(44)? as usize;
        let (name, after_name) = c_string(info, at + MODULE_FIXED_BYTES, "module name")?;
        let (object, after_object) = c_string(info, after_name, "object name")?;
        let symbol_stream = if stream == NIL_STREAM_INDEX {
            None
        } else {
            let index = usize::from(stream);
            let seen = named
                .get_mut(index)
                .ok_or(PdbError::BadOffset("module symbol stream"))?;
            if std::mem::replace(seen, true) {
                return Err(PdbError::SharedStream(index));
            }
            Some(index)
        };
        modules.push(Module {
            name,
            object,
            symbol_stream,
            symbol_bytes,
            c11_bytes,
            c13_bytes,
        });
        at = after_object.next_multiple_of(4);
    }
    Ok(modules)
}

/// Procedures, separated-code blocks, and data symbols of one module's
/// symbol records. A data symbol inside a procedure's scope records that
/// procedure; scopes are tracked by a depth counter, never by recursion.
fn parse_symbols(symbols: &[u8]) -> Result<(Vec<Procedure>, Vec<DataSymbol>), PdbError> {
    let mut procedures: Vec<Procedure> = Vec::new();
    let mut data: Vec<DataSymbol> = Vec::new();
    // Record offset (from the stream start) of each procedure, so an
    // S_SEPCODE's parent pointer finds its procedure.
    let mut by_offset: BTreeMap<u32, usize> = BTreeMap::new();
    let mut depth = 0usize;
    let mut scope: Option<String> = None;
    for_each_record(symbols, 4, MAX_SYMBOLS_PER_MODULE, |kind, record, at| {
        match kind {
            S_LPROC32 | S_GPROC32 | S_LPROC32_ID | S_GPROC32_ID => {
                // Parent, End, Next, Len, DbgStart, DbgEnd, TypeIndex,
                // Offset, Segment, Flags, Name.
                let length = u32_at(record, 12).ok_or(PdbError::Truncated("procedure"))?;
                let offset = u32_at(record, 28).ok_or(PdbError::Truncated("procedure"))?;
                let segment = u16_at(record, 32).ok_or(PdbError::Truncated("procedure"))?;
                let (name, _) = c_string(record, 35, "procedure name")?;
                let position = u32::try_from(at).map_err(|_| PdbError::TooMany("symbol bytes"))?;
                by_offset.insert(position, procedures.len());
                if depth == 0 {
                    scope = Some(name.clone());
                }
                procedures.push(Procedure {
                    name,
                    global: matches!(kind, S_GPROC32 | S_GPROC32_ID),
                    segment,
                    offset,
                    length,
                    separated: Vec::new(),
                });
            }
            S_SEPCODE => {
                // Parent, End, Length, Flags, Offset, ParentOffset,
                // Section, ParentSection.
                let parent = u32_at(record, 0).ok_or(PdbError::Truncated("separated code"))?;
                let length = u32_at(record, 8).ok_or(PdbError::Truncated("separated code"))?;
                let offset = u32_at(record, 16).ok_or(PdbError::Truncated("separated code"))?;
                let segment = u16_at(record, 24).ok_or(PdbError::Truncated("separated code"))?;
                let index = *by_offset
                    .get(&parent)
                    .ok_or(PdbError::BadOffset("separated code parent"))?;
                procedures[index].separated.push((segment, offset, length));
            }
            S_GDATA32 | S_LDATA32 => {
                let procedure = if depth > 0 { scope.clone() } else { None };
                data.push(data_symbol(kind, record, procedure)?);
            }
            _ => {}
        }
        if SCOPE_OPENERS.contains(&kind) {
            depth = depth.saturating_add(1);
        } else if SCOPE_CLOSERS.contains(&kind) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                scope = None;
            }
        }
        Ok(())
    })?;
    Ok((procedures, data))
}

/// The line blocks and file checksums of one module's C13 subsections.
fn parse_c13(data: &[u8], debug: &mut ModuleDebug) -> Result<(), PdbError> {
    let mut at = 0usize;
    let mut total_lines = 0usize;
    while at + 8 <= data.len() {
        let kind = u32_at(data, at).ok_or(PdbError::Truncated("subsection"))?;
        let length = u32_at(data, at + 4).ok_or(PdbError::Truncated("subsection"))? as usize;
        let body = data
            .get(at + 8..(at + 8).saturating_add(length))
            .ok_or(PdbError::Truncated("subsection"))?;
        if kind & DEBUG_S_IGNORE == 0 {
            match kind {
                DEBUG_S_LINES => parse_lines(body, &mut debug.lines, &mut total_lines)?,
                DEBUG_S_FILECHKSMS => parse_checksums(body, &mut debug.checksums)?,
                _ => {}
            }
        }
        at = (at + 8 + length).next_multiple_of(4);
    }
    Ok(())
}

fn parse_lines(
    body: &[u8],
    blocks: &mut Vec<LineBlock>,
    total: &mut usize,
) -> Result<(), PdbError> {
    let offset = u32_at(body, 0).ok_or(PdbError::Truncated("lines header"))?;
    let segment = u16_at(body, 4).ok_or(PdbError::Truncated("lines header"))?;
    let flags = u16_at(body, 6).ok_or(PdbError::Truncated("lines header"))?;
    let code_size = u32_at(body, 8).ok_or(PdbError::Truncated("lines header"))?;
    let columns = flags & CV_LINES_HAVE_COLUMNS != 0;
    let mut at = 12usize;
    while at + 12 <= body.len() {
        let file = u32_at(body, at).ok_or(PdbError::Truncated("line block"))?;
        let count = u32_at(body, at + 4).ok_or(PdbError::Truncated("line block"))? as usize;
        let block_size = u32_at(body, at + 8).ok_or(PdbError::Truncated("line block"))? as usize;
        let entry_bytes = if columns { 12 } else { 8 };
        let needed = count
            .checked_mul(entry_bytes)
            .and_then(|bytes| bytes.checked_add(12))
            .ok_or(PdbError::TooMany("line entries"))?;
        if needed > block_size || at + block_size > body.len() {
            return Err(PdbError::Truncated("line block"));
        }
        *total += count;
        if *total > MAX_LINES_PER_MODULE {
            return Err(PdbError::TooMany("line entries"));
        }
        let mut lines = Vec::with_capacity(count);
        for index in 0..count {
            let entry = at + 12 + index * 8;
            let code = u32_at(body, entry).ok_or(PdbError::Truncated("line entry"))?;
            let packed = u32_at(body, entry + 4).ok_or(PdbError::Truncated("line entry"))?;
            let line = packed & 0x00ff_ffff;
            if !HIDDEN_LINES.contains(&line) {
                lines.push(LineEntry { offset: code, line });
            }
        }
        blocks.push(LineBlock {
            segment,
            offset,
            code_size,
            file,
            lines,
        });
        at += block_size;
    }
    Ok(())
}

fn parse_checksums(
    body: &[u8],
    checksums: &mut BTreeMap<u32, FileChecksum>,
) -> Result<(), PdbError> {
    let mut at = 0usize;
    while at + 6 <= body.len() {
        if checksums.len() >= MAX_LINES_PER_MODULE {
            return Err(PdbError::TooMany("file checksums"));
        }
        let name = u32_at(body, at).ok_or(PdbError::Truncated("file checksum"))?;
        let size = usize::from(body[at + 4]);
        let kind = body[at + 5];
        let bytes = body
            .get(at + 6..at + 6 + size)
            .ok_or(PdbError::Truncated("file checksum"))?
            .to_vec();
        let key = u32::try_from(at).map_err(|_| PdbError::TooMany("checksum bytes"))?;
        checksums.insert(key, FileChecksum { name, kind, bytes });
        at = (at + 6 + size).next_multiple_of(4);
    }
    Ok(())
}

/// The NUL-terminated UTF-8 string at `start` and the offset after its NUL.
fn c_string(bytes: &[u8], start: usize, what: &'static str) -> Result<(String, usize), PdbError> {
    let rest = bytes.get(start..).ok_or(PdbError::Truncated(what))?;
    let window = &rest[..rest.len().min(MAX_NAME_BYTES + 1)];
    let length = window
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(PdbError::BadName(what))?;
    let text = std::str::from_utf8(&window[..length]).map_err(|_| PdbError::BadName(what))?;
    Ok((text.to_owned(), start + length + 1))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn i32_at(bytes: &[u8], offset: usize) -> Option<i32> {
    u32_at(bytes, offset).map(|value| value as i32)
}
