//! Bounded reader for DynamoRIO `drcov` coverage logs (T08 §4.7, §4.11).
//!
//! An analyst who already recorded coverage with DynamoRIO's `drcov` client
//! can bring it in: [`read`] turns one log into a standalone
//! [`DrcovCoverage`]. T08-M2 moves this module under `trace::import` and maps
//! the blocks onto Aletheia's own; nothing here knows about PE images.
//!
//! ## Format
//!
//! Checked against DynamoRIO's sources at commit `5aeee71f` (2026-11-26):
//! `ext/drcovlib/drcovlib.h`, `drcovlib.c` and `modules.c`, and the
//! `drcov2lcov` post-processor. The user documentation (`page_drcov.html`)
//! does not describe the layout. A log is text lines, then a binary table:
//!
//! ```text
//! DRCOV VERSION: 3
//! DRCOV FLAVOR: drcov
//! Module Table: version 5, count 3
//! Columns: id, containing_id, start, end, entry, offset, preferred_base, checksum, timestamp, path
//!   0,   0, 0x00007ff6b9d10000, 0x00007ff6b9d17000, 0x00007ff6b9d11234, 0000000000000000, 0x0000000140000000, 0x0000c1a5, 0x6543210f,  C:\work\app.exe
//!   ...
//! BB Table: 6 bbs
//! <6 x {u32 start, u16 size, u16 mod_id}, little-endian>
//! ```
//!
//! - `DRCOV VERSION` 2 records a block start as an offset from its module's
//!   base; 3, DynamoRIO's current version, as an offset from the module
//!   *segment* (its own module-table entry). Other versions are rejected.
//! - `DRCOV FLAVOR` is `drcov`, or `drcov-64` and `drcov-32` on Linux.
//!   DynamoRIO marks a different block layout with a different flavor, so
//!   other flavors are rejected.
//! - Module tables 2 to 5 are read by the names on their `Columns:` line, so
//!   the Windows-only `checksum, timestamp` pair and the later
//!   `containing_id` (3), `offset` (4) and `preferred_base` (5) columns need
//!   no per-version layout; version 2 calls the `start` column `base`. The
//!   path is the rest of its line, commas included. Rejected: the legacy
//!   version 1 table (DynamoRIO 6.x, no `Columns:` line), tables of version 3
//!   or later without `containing_id`, and columns this reader does not know,
//!   including a client's `(custom fields)`: a custom field may hold commas,
//!   and then no field after it can be found.
//! - A module id equals its line index. A module DynamoRIO splits into
//!   segments has consecutive entries, the main entry (`containing_id == id`)
//!   first and lowest. Entries may overlap: a module unloaded and another
//!   loaded at its address both stay in the table.
//! - A block entry names a module id, or [`UNKNOWN_MODULE`] for code outside
//!   every module (its start is then a truncated address). drcov does not
//!   de-duplicate blocks; [`DrcovCoverage::executed`] does.
//! - Text block tables (`drcov -dump_text`) are rejected with
//!   [`DrcovError::TextBlockTable`]; the default binary dump is read.
//!
//! ## Hostile input
//!
//! Every count, offset and size is checked before use. Budgets come from the
//! caller's [`Limits`], never from the file: the module count is checked
//! against its limit, and the block count against its limit and then against
//! the bytes that follow, before anything is allocated. Lines are found with
//! a search bounded by [`Limits::line_bytes`], and exactly one line end is
//! consumed before the binary table (DynamoRIO's own reader skips every CR
//! and LF there, which misreads a first block whose start begins with 0x0A).
//!
//! Structure the reader needs to interpret coverage is an error with no
//! partial result: the header lines, versions, flavor and columns, module ids
//! and ranges, the block count, a block naming a module the table lacks, and
//! a block that runs past its module (version 2) or segment (version 3).
//! Detail that does not change what the kept blocks mean is a [`Diagnostic`]:
//! CRLF line ends (DynamoRIO writes LF, and a conversion that added CRs can
//! also have changed the binary table), blocks outside every module and empty
//! blocks (both counted, not kept), and bytes after the table. Module paths
//! are labels, never paths to open: invalid UTF-8 is replaced and control
//! characters are escaped.

use crate::cancellation::{Cancellation, Cancelled};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;

/// The first bytes of every drcov log.
pub const SIGNATURE: &[u8] = b"DRCOV VERSION: ";
/// `DRCOV_VERSION_MODULE_OFFSETS`: block starts are offsets from the module
/// base.
pub const VERSION_MODULE_OFFSETS: u32 = 2;
/// `DRCOV_VERSION_SEGMENT_OFFSETS`, DynamoRIO's current version: block starts
/// are offsets from the module segment.
pub const VERSION_SEGMENT_OFFSETS: u32 = 3;
/// The oldest module table read here, the first with a `Columns:` line.
pub const MIN_MODULE_TABLE_VERSION: u32 = 2;
/// `MODULE_FILE_VERSION` in DynamoRIO's `modules.c`.
pub const MAX_MODULE_TABLE_VERSION: u32 = 5;
/// `UNKNOWN_MODULE_ID`: the block lies outside every module.
pub const UNKNOWN_MODULE: u16 = u16::MAX;
/// Module ids lie below [`UNKNOWN_MODULE`], so a table holds at most this many.
pub const MAX_MODULES: usize = UNKNOWN_MODULE as usize;
/// `bb_entry_t`: `u32 start | u16 size | u16 mod_id`, little-endian.
pub const BLOCK_ENTRY_BYTES: usize = 8;

const MIB: usize = 1024 * 1024;
const TEXT_TABLE_HEADER: &[u8] = b"module id, start, size:";
/// Loops check for cancellation once per this many items.
const BLOCK_CANCEL_STRIDE: u32 = 1 << 16;
const MODULE_CANCEL_STRIDE: usize = 1024;

const VERSION_FORM: &str = "DRCOV VERSION: <version>";
const FLAVOR_FORM: &str = "DRCOV FLAVOR: <flavor>";
const MODULE_TABLE_FORM: &str = "Module Table: version <version>, count <count>";
const COLUMNS_FORM: &str = "Columns: <name>, ..., path";
const BLOCK_TABLE_FORM: &str = "BB Table: <count> bbs";

/// Reader budgets, chosen here; T08 §4.3's trace budgets apply when T08-M2
/// writes the result into a trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// Module-table entries; never more than [`MAX_MODULES`], whatever this
    /// says.
    pub modules: usize,
    /// Block-table entries, kept or not. A kept block takes 8 bytes.
    pub blocks: usize,
    /// One text line without its line end. The default holds the other
    /// fields of a module line and a 4,096-byte path.
    pub line_bytes: usize,
    /// All text lines together, plus whatever escaping adds to kept paths.
    pub text_bytes: usize,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        modules: MAX_MODULES,
        blocks: 16 * MIB,
        line_bytes: 8 * 1024,
        text_bytes: 16 * MIB,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which budget a [`DrcovError::LimitExceeded`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    Modules,
    Blocks,
    TextBytes,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Modules => "modules",
            Self::Blocks => "block entries",
            Self::TextBytes => "text bytes",
        })
    }
}

/// The `DRCOV FLAVOR` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Flavor {
    /// Windows, macOS and other non-Linux builds.
    #[serde(rename = "drcov")]
    Drcov,
    /// A 32-bit Linux build.
    #[serde(rename = "drcov-32")]
    Drcov32,
    /// A 64-bit Linux build.
    #[serde(rename = "drcov-64")]
    Drcov64,
}

impl Flavor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Drcov => "drcov",
            Self::Drcov32 => "drcov-32",
            Self::Drcov64 => "drcov-64",
        }
    }

    fn from_bytes(name: &[u8]) -> Option<Self> {
        match name {
            b"drcov" => Some(Self::Drcov),
            b"drcov-32" => Some(Self::Drcov32),
            b"drcov-64" => Some(Self::Drcov64),
            _ => None,
        }
    }
}

impl fmt::Display for Flavor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A module-table column, by the name on the `Columns:` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    Id,
    ContainingId,
    /// `start`, or `base` in version 2 tables.
    Start,
    End,
    Entry,
    Offset,
    PreferredBase,
    Checksum,
    Timestamp,
    Path,
}

impl Column {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::ContainingId => "containing_id",
            Self::Start => "start",
            Self::End => "end",
            Self::Entry => "entry",
            Self::Offset => "offset",
            Self::PreferredBase => "preferred_base",
            Self::Checksum => "checksum",
            Self::Timestamp => "timestamp",
            Self::Path => "path",
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"id" => Self::Id,
            b"containing_id" => Self::ContainingId,
            b"start" | b"base" => Self::Start,
            b"end" => Self::End,
            b"entry" => Self::Entry,
            b"offset" => Self::Offset,
            b"preferred_base" => Self::PreferredBase,
            b"checksum" => Self::Checksum,
            b"timestamp" => Self::Timestamp,
            b"path" => Self::Path,
            _ => return None,
        })
    }
}

impl fmt::Display for Column {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One module-table entry: a whole module, the main entry of a segmented
/// module, or one of its later segments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DrcovModule {
    pub id: u16,
    /// The main entry this entry belongs to; `id` itself for a main entry,
    /// and for every entry of a table without the column.
    pub containing_id: u16,
    #[serde(serialize_with = "hex::u64")]
    pub start: u64,
    /// Exclusive; always above `start`.
    #[serde(serialize_with = "hex::u64")]
    pub end: u64,
    #[serde(serialize_with = "hex::opt_u64")]
    pub entry: Option<u64>,
    /// The segment's offset in its file (module table 4 and later).
    #[serde(serialize_with = "hex::opt_u64")]
    pub offset: Option<u64>,
    #[serde(serialize_with = "hex::opt_u64")]
    pub preferred_base: Option<u64>,
    #[serde(serialize_with = "hex::opt_u32")]
    pub checksum: Option<u32>,
    #[serde(serialize_with = "hex::opt_u32")]
    pub timestamp: Option<u32>,
    /// The path the recording machine reported: a label, never opened.
    pub path: String,
}

impl DrcovModule {
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_segment(&self) -> bool {
        self.containing_id != self.id
    }
}

/// One kept block entry, as recorded: `start` is an offset from the module
/// base (version 2) or from the entry `module` names (version 3). Use
/// [`DrcovCoverage::module_offset`] for an offset from the module's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct DrcovBlock {
    pub module: u16,
    pub start: u32,
    pub size: u16,
}

/// A block start as an offset from the start of its main module entry. For
/// a PE image that start is the load address, so the offset is an RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct ModuleOffset {
    /// The main entry's id.
    pub module: u16,
    pub offset: u64,
}

/// A distinct executed block: `records` counts the block entries that named
/// it (drcov does not count executions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExecutedBlock {
    pub module: u16,
    pub offset: u64,
    pub size: u16,
    pub records: u32,
}

/// Findings that leave the kept blocks meaningful.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    /// Text lines that ended in CR LF. DynamoRIO writes LF, so the file went
    /// through a line-ending conversion, which may also have changed bytes of
    /// the binary block table.
    CrlfLineEnds { lines: usize },
    /// Block entries outside every module ([`UNKNOWN_MODULE`]): their starts
    /// are truncated addresses, so they are counted and not kept.
    UnknownModuleBlocks { count: u32 },
    /// Zero-size block entries, counted and not kept.
    EmptyBlocks { count: u32, first_index: u32 },
    /// Bytes after the block table.
    TrailingBytes { offset: usize, count: usize },
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrlfLineEnds { lines } => write!(
                f,
                "{lines} text lines end in CR LF; DynamoRIO writes LF, so a line-ending \
                 conversion may also have changed the binary block table"
            ),
            Self::UnknownModuleBlocks { count } => {
                write!(
                    f,
                    "{count} block entries lie outside every module and are not kept"
                )
            }
            Self::EmptyBlocks { count, first_index } => write!(
                f,
                "{count} block entries have size 0 and are not kept (the first is entry {first_index})"
            ),
            Self::TrailingBytes { offset, count } => {
                write!(
                    f,
                    "{count} bytes follow the block table at file offset {offset:#x}"
                )
            }
        }
    }
}

/// One drcov log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DrcovCoverage {
    /// `DRCOV VERSION`: [`VERSION_MODULE_OFFSETS`] or
    /// [`VERSION_SEGMENT_OFFSETS`].
    pub version: u32,
    pub flavor: Flavor,
    pub module_table_version: u32,
    /// The `Columns:` line, in order.
    pub columns: Vec<Column>,
    /// Indexed by module id.
    pub modules: Vec<DrcovModule>,
    /// The `BB Table` count: every entry, kept or not.
    pub block_entries: u32,
    /// Kept entries in file order, repeats included. Each names a module in
    /// `modules` and lies inside it.
    pub blocks: Vec<DrcovBlock>,
    pub diagnostics: Vec<Diagnostic>,
}

impl DrcovCoverage {
    /// `block`'s start as an offset from its main module entry, or `None`
    /// when the block names no module here.
    pub fn module_offset(&self, block: &DrcovBlock) -> Option<ModuleOffset> {
        let entry = self.modules.get(usize::from(block.module))?;
        let main = self.modules.get(usize::from(entry.containing_id))?;
        let base = if self.version == VERSION_MODULE_OFFSETS {
            0
        } else {
            entry.start.checked_sub(main.start)?
        };
        Some(ModuleOffset {
            module: entry.containing_id,
            offset: base.checked_add(u64::from(block.start))?,
        })
    }

    /// Distinct `(module, offset, size)` blocks, sorted, with the number of
    /// entries that recorded each.
    pub fn executed(&self) -> Vec<ExecutedBlock> {
        let mut merged = BTreeMap::<(u16, u64, u16), u32>::new();
        for block in &self.blocks {
            if let Some(at) = self.module_offset(block) {
                let records = merged
                    .entry((at.module, at.offset, block.size))
                    .or_insert(0);
                *records = records.saturating_add(1);
            }
        }
        merged
            .into_iter()
            .map(|((module, offset, size), records)| ExecutedBlock {
                module,
                offset,
                size,
                records,
            })
            .collect()
    }
}

/// Failures that leave no usable coverage. Line numbers count from 1.
#[derive(Debug, thiserror::Error)]
pub enum DrcovError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("not a drcov log: the file does not start with `DRCOV VERSION: `")]
    NotDrcov,
    #[error("line {line}: expected `{expected}`, but the file ends")]
    UnexpectedEnd { line: usize, expected: &'static str },
    #[error("line {line} ends without a line feed: the file is truncated")]
    Unterminated { line: usize },
    #[error("line {line} is longer than the {limit}-byte line limit")]
    LineTooLong { line: usize, limit: usize },
    #[error("line {line}: expected `{expected}`")]
    BadLine { line: usize, expected: &'static str },
    #[error("drcov version {version} is not read; versions 2 and 3 are")]
    UnsupportedVersion { version: u32 },
    #[error("drcov flavor `{flavor}` is not read; drcov, drcov-32 and drcov-64 are")]
    UnsupportedFlavor { flavor: String },
    #[error("module table version {version} is not read; versions 2 to 5 are")]
    UnsupportedModuleTableVersion { version: u32 },
    #[error("{count} {kind} exceed the limit of {limit}")]
    LimitExceeded {
        kind: LimitKind,
        count: u64,
        limit: usize,
    },
    #[error("line {line}: unknown module-table column `{name}`")]
    UnknownColumn { line: usize, name: String },
    #[error("line {line}: column `{column}` appears twice")]
    DuplicateColumn { line: usize, column: Column },
    #[error("line {line}: the module table has no `{column}` column")]
    MissingColumn { line: usize, column: Column },
    #[error("line {line}: `path` must be the last column")]
    PathNotLast { line: usize },
    #[error("line {line}: the module entry has {fields} of {columns} fields")]
    ShortModuleLine {
        line: usize,
        fields: usize,
        columns: usize,
    },
    #[error("line {line}: bad `{column}` value")]
    BadNumber { line: usize, column: Column },
    #[error("line {line}: module id {found} where {expected} was expected")]
    ModuleIdMismatch {
        line: usize,
        expected: usize,
        found: u32,
    },
    #[error("line {line}: module id {id} is already used")]
    DuplicateModuleId { line: usize, id: u32 },
    #[error(
        "line {line}: module {id} names containing module {containing_id}, which is neither \
         its own id nor the module of the entry before it"
    )]
    BadContainingId {
        line: usize,
        id: u16,
        containing_id: u32,
    },
    #[error(
        "line {line}: segment {id} starts at {start:#x}, below its module's start {module_start:#x}"
    )]
    SegmentBeforeModule {
        line: usize,
        id: u16,
        start: u64,
        module_start: u64,
    },
    #[error("line {line}: module range {start:#x}..{end:#x} is empty or reversed")]
    BadModuleRange { line: usize, start: u64, end: u64 },
    #[error("line {line}: the module table promises {expected} modules and holds {found}")]
    ModuleTableShort {
        line: usize,
        expected: u32,
        found: usize,
    },
    #[error(
        "line {line}: text block tables (drcov -dump_text) are not read; record with the default \
         binary dump"
    )]
    TextBlockTable { line: usize },
    #[error(
        "the block table promises {count} entries ({needed} bytes) and {available} bytes follow"
    )]
    BlockTableTruncated {
        count: u32,
        needed: u64,
        available: usize,
    },
    #[error(
        "block entry {index} at file offset {offset:#x} names module {module}; the table has {modules}"
    )]
    BadBlockModule {
        index: u32,
        offset: usize,
        module: u16,
        modules: usize,
    },
    #[error(
        "block entry {index} at file offset {offset:#x}: {start:#x} + {size} runs past the \
         {extent:#x}-byte extent of module {module}"
    )]
    BlockOutsideModule {
        index: u32,
        offset: usize,
        module: u16,
        start: u32,
        size: u16,
        extent: u64,
    },
}

/// Whether `bytes` starts like a drcov log.
pub fn is_drcov(bytes: &[u8]) -> bool {
    bytes.starts_with(SIGNATURE)
}

/// Reads one drcov log. See the module documentation for what is checked.
pub fn read(
    bytes: &[u8],
    limits: Limits,
    cancel: Cancellation<'_>,
) -> Result<DrcovCoverage, DrcovError> {
    cancel.check()?;
    if !is_drcov(bytes) {
        return Err(DrcovError::NotDrcov);
    }
    let mut lines = Lines::new(bytes, limits);
    let version = read_version(&mut lines)?;
    let flavor = read_flavor(&mut lines)?;
    let (module_table_version, module_count) = read_module_table_header(&mut lines)?;
    let columns = read_columns(&mut lines, module_table_version)?;
    let modules = read_modules(&mut lines, &columns, module_count, cancel)?;
    let block_entries = read_block_table_header(&mut lines)?;
    if lines.rest().starts_with(TEXT_TABLE_HEADER) {
        return Err(DrcovError::TextBlockTable {
            line: lines.line + 1,
        });
    }
    let mut diagnostics = Vec::new();
    if lines.crlf > 0 {
        diagnostics.push(Diagnostic::CrlfLineEnds { lines: lines.crlf });
    }
    let blocks = read_blocks(
        &lines,
        block_entries,
        &extents(&modules, version),
        cancel,
        &mut diagnostics,
    )?;
    Ok(DrcovCoverage {
        version,
        flavor,
        module_table_version,
        columns,
        modules,
        block_entries,
        blocks,
        diagnostics,
    })
}

/// A bounded line cursor over the text part of a log.
struct Lines<'a> {
    bytes: &'a [u8],
    /// Start of the next line; never past `bytes.len()`.
    at: usize,
    /// Number of the last line returned.
    line: usize,
    crlf: usize,
    text: usize,
    limits: Limits,
}

impl<'a> Lines<'a> {
    fn new(bytes: &'a [u8], limits: Limits) -> Self {
        Self {
            bytes,
            at: 0,
            line: 0,
            crlf: 0,
            text: 0,
            limits,
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    /// The next line without its LF or CR LF, or `None` at the end of input.
    fn next_line(&mut self) -> Result<Option<&'a [u8]>, DrcovError> {
        let rest = self.rest();
        if rest.is_empty() {
            return Ok(None);
        }
        let number = self.line + 1;
        let limit = self.limits.line_bytes;
        let too_long = DrcovError::LineTooLong {
            line: number,
            limit,
        };
        // The line, a CR and the LF: anything longer is over the limit.
        let window = &rest[..rest.len().min(limit.saturating_add(2))];
        let Some(newline) = window.iter().position(|&byte| byte == b'\n') else {
            return Err(if rest.len() > window.len() {
                too_long
            } else {
                DrcovError::Unterminated { line: number }
            });
        };
        let mut content = &window[..newline];
        if let Some(stripped) = content.strip_suffix(b"\r") {
            content = stripped;
            self.crlf += 1;
        }
        if content.len() > limit {
            return Err(too_long);
        }
        self.charge(content.len())?;
        self.at += newline + 1;
        self.line = number;
        Ok(Some(content))
    }

    fn expect(&mut self, form: &'static str) -> Result<&'a [u8], DrcovError> {
        self.next_line()?.ok_or(DrcovError::UnexpectedEnd {
            line: self.line + 1,
            expected: form,
        })
    }

    fn charge(&mut self, bytes: usize) -> Result<(), DrcovError> {
        self.text = self.text.saturating_add(bytes);
        if self.text > self.limits.text_bytes {
            return Err(DrcovError::LimitExceeded {
                kind: LimitKind::TextBytes,
                count: self.text as u64,
                limit: self.limits.text_bytes,
            });
        }
        Ok(())
    }
}

fn bad_line(line: usize, expected: &'static str) -> DrcovError {
    DrcovError::BadLine { line, expected }
}

fn read_version(lines: &mut Lines<'_>) -> Result<u32, DrcovError> {
    let line = lines.expect(VERSION_FORM)?;
    let version = line
        .strip_prefix(b"DRCOV VERSION:")
        .and_then(|rest| decimal(trim(rest)))
        .ok_or_else(|| bad_line(lines.line, VERSION_FORM))?;
    match version {
        VERSION_MODULE_OFFSETS | VERSION_SEGMENT_OFFSETS => Ok(version),
        _ => Err(DrcovError::UnsupportedVersion { version }),
    }
}

fn read_flavor(lines: &mut Lines<'_>) -> Result<Flavor, DrcovError> {
    let line = lines.expect(FLAVOR_FORM)?;
    let name = line
        .strip_prefix(b"DRCOV FLAVOR:")
        .map(trim)
        .ok_or_else(|| bad_line(lines.line, FLAVOR_FORM))?;
    Flavor::from_bytes(name).ok_or_else(|| DrcovError::UnsupportedFlavor {
        flavor: label(name),
    })
}

/// The module-table version and the module count, checked against the
/// limits.
fn read_module_table_header(lines: &mut Lines<'_>) -> Result<(u32, u32), DrcovError> {
    let line = lines.expect(MODULE_TABLE_FORM)?;
    let number = lines.line;
    let rest = line
        .strip_prefix(b"Module Table:")
        .map(trim)
        .ok_or_else(|| bad_line(number, MODULE_TABLE_FORM))?;
    let Some(rest) = rest.strip_prefix(b"version") else {
        // DynamoRIO 6.x wrote `Module Table: <count>`, the unversioned table.
        return Err(match decimal(rest) {
            Some(_) => DrcovError::UnsupportedModuleTableVersion { version: 1 },
            None => bad_line(number, MODULE_TABLE_FORM),
        });
    };
    let (version, count) = split_once(rest, b", count")
        .and_then(|(version, count)| Some((decimal(trim(version))?, decimal(trim(count))?)))
        .ok_or_else(|| bad_line(number, MODULE_TABLE_FORM))?;
    if !(MIN_MODULE_TABLE_VERSION..=MAX_MODULE_TABLE_VERSION).contains(&version) {
        return Err(DrcovError::UnsupportedModuleTableVersion { version });
    }
    let limit = lines.limits.modules.min(MAX_MODULES);
    if count as usize > limit {
        return Err(DrcovError::LimitExceeded {
            kind: LimitKind::Modules,
            count: u64::from(count),
            limit,
        });
    }
    Ok((version, count))
}

fn read_columns(lines: &mut Lines<'_>, version: u32) -> Result<Vec<Column>, DrcovError> {
    let line = lines.expect(COLUMNS_FORM)?;
    let number = lines.line;
    let names = line
        .strip_prefix(b"Columns:")
        .ok_or_else(|| bad_line(number, COLUMNS_FORM))?;
    let mut columns = Vec::new();
    for name in names.split(|&byte| byte == b',') {
        let name = trim(name);
        let column = Column::from_name(name).ok_or_else(|| DrcovError::UnknownColumn {
            line: number,
            name: label(name),
        })?;
        if columns.last() == Some(&Column::Path) {
            return Err(DrcovError::PathNotLast { line: number });
        }
        if columns.contains(&column) {
            return Err(DrcovError::DuplicateColumn {
                line: number,
                column,
            });
        }
        columns.push(column);
    }
    let mut required = vec![Column::Id, Column::Start, Column::End, Column::Path];
    if version >= 3 {
        required.push(Column::ContainingId);
    }
    if let Some(&column) = required.iter().find(|column| !columns.contains(column)) {
        return Err(DrcovError::MissingColumn {
            line: number,
            column,
        });
    }
    Ok(columns)
}

fn read_modules(
    lines: &mut Lines<'_>,
    columns: &[Column],
    count: u32,
    cancel: Cancellation<'_>,
) -> Result<Vec<DrcovModule>, DrcovError> {
    // Grows one checked line at a time; `count` is within `Limits::modules`.
    let mut modules = Vec::new();
    for index in 0..count as usize {
        if index.is_multiple_of(MODULE_CANCEL_STRIDE) {
            cancel.check()?;
        }
        let short = |line| DrcovError::ModuleTableShort {
            line,
            expected: count,
            found: index,
        };
        let Some(line) = lines.next_line()? else {
            return Err(short(lines.line + 1));
        };
        if line.starts_with(b"BB Table:") {
            return Err(short(lines.line));
        }
        let (module, raw_path) = parse_module(line, lines.line, columns, &modules)?;
        lines.charge(module.path.len().saturating_sub(raw_path))?;
        modules.push(module);
    }
    Ok(modules)
}

/// One module line, checked against the entries before it. Also returns the
/// raw path length, so the caller can charge what escaping added.
fn parse_module(
    line: &[u8],
    number: usize,
    columns: &[Column],
    previous: &[DrcovModule],
) -> Result<(DrcovModule, usize), DrcovError> {
    let index = previous.len();
    let mut fields = line.splitn(columns.len(), |&byte| byte == b',');
    let (mut id, mut containing, mut start, mut end) = (None, None, None, None);
    let mut module = DrcovModule {
        id: 0,
        containing_id: 0,
        start: 0,
        end: 0,
        entry: None,
        offset: None,
        preferred_base: None,
        checksum: None,
        timestamp: None,
        path: String::new(),
    };
    let mut raw_path: &[u8] = &[];
    for (position, &column) in columns.iter().enumerate() {
        let field = fields.next().ok_or(DrcovError::ShortModuleLine {
            line: number,
            fields: position,
            columns: columns.len(),
        })?;
        let bad = || DrcovError::BadNumber {
            line: number,
            column,
        };
        let value = trim(field);
        match column {
            Column::Id => id = Some(decimal(value).ok_or_else(bad)?),
            Column::ContainingId => containing = Some(decimal(value).ok_or_else(bad)?),
            Column::Start => start = Some(hex_u64(value).ok_or_else(bad)?),
            Column::End => end = Some(hex_u64(value).ok_or_else(bad)?),
            Column::Entry => module.entry = Some(hex_u64(value).ok_or_else(bad)?),
            Column::Offset => module.offset = Some(hex_u64(value).ok_or_else(bad)?),
            Column::PreferredBase => module.preferred_base = Some(hex_u64(value).ok_or_else(bad)?),
            Column::Checksum => module.checksum = Some(hex_u32(value).ok_or_else(bad)?),
            Column::Timestamp => module.timestamp = Some(hex_u32(value).ok_or_else(bad)?),
            // DynamoRIO pads the path with a space; trailing spaces belong to it.
            Column::Path => raw_path = trim_start(field),
        }
    }
    let missing = |column| DrcovError::MissingColumn {
        line: number,
        column,
    };
    let found = id.ok_or_else(|| missing(Column::Id))?;
    let start = start.ok_or_else(|| missing(Column::Start))?;
    let end = end.ok_or_else(|| missing(Column::End))?;
    if found as usize != index {
        return Err(if (found as usize) < index {
            DrcovError::DuplicateModuleId {
                line: number,
                id: found,
            }
        } else {
            DrcovError::ModuleIdMismatch {
                line: number,
                expected: index,
                found,
            }
        });
    }
    // `index` is below the module count, which is at most MAX_MODULES.
    let id = u16::try_from(index).map_err(|_| DrcovError::LimitExceeded {
        kind: LimitKind::Modules,
        count: index as u64 + 1,
        limit: MAX_MODULES,
    })?;
    let containing = containing.unwrap_or(found);
    let containing_id = if containing == found {
        id
    } else {
        match index.checked_sub(1).and_then(|last| previous.get(last)) {
            Some(last) if u32::from(last.containing_id) == containing => last.containing_id,
            _ => {
                return Err(DrcovError::BadContainingId {
                    line: number,
                    id,
                    containing_id: containing,
                });
            }
        }
    };
    if end <= start {
        return Err(DrcovError::BadModuleRange {
            line: number,
            start,
            end,
        });
    }
    if let Some(main) = previous.get(usize::from(containing_id))
        && start < main.start
    {
        return Err(DrcovError::SegmentBeforeModule {
            line: number,
            id,
            start,
            module_start: main.start,
        });
    }
    module.id = id;
    module.containing_id = containing_id;
    module.start = start;
    module.end = end;
    module.path = label(raw_path);
    Ok((module, raw_path.len()))
}

/// The `BB Table` count, checked against the block limit.
fn read_block_table_header(lines: &mut Lines<'_>) -> Result<u32, DrcovError> {
    let line = lines.expect(BLOCK_TABLE_FORM)?;
    let count = line
        .strip_prefix(b"BB Table:")
        .and_then(|rest| trim(rest).strip_suffix(b"bbs"))
        .and_then(|count| decimal(trim(count)))
        .ok_or_else(|| bad_line(lines.line, BLOCK_TABLE_FORM))?;
    if count as usize > lines.limits.blocks {
        return Err(DrcovError::LimitExceeded {
            kind: LimitKind::Blocks,
            count: u64::from(count),
            limit: lines.limits.blocks,
        });
    }
    Ok(count)
}

/// For each module entry, how far a block start may reach: the entry's own
/// size in version 3; in version 2, where starts are offsets from the main
/// entry, the extent of the main entry and its segments.
fn extents(modules: &[DrcovModule], version: u32) -> Vec<u64> {
    if version != VERSION_MODULE_OFFSETS {
        return modules.iter().map(DrcovModule::size).collect();
    }
    let mut extents = vec![0; modules.len()];
    let mut group = 0;
    while let Some(main) = modules.get(group) {
        let members = modules[group..]
            .iter()
            .take_while(|module| usize::from(module.containing_id) == group)
            .count()
            .max(1);
        let end = modules[group..group + members]
            .iter()
            .map(|module| module.end)
            .max()
            .unwrap_or(main.end);
        extents[group..group + members].fill(end.saturating_sub(main.start));
        group += members;
    }
    extents
}

fn read_blocks(
    lines: &Lines<'_>,
    count: u32,
    extents: &[u64],
    cancel: Cancellation<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<DrcovBlock>, DrcovError> {
    let table_offset = lines.at;
    let rest = lines.rest();
    let needed = u64::from(count) * BLOCK_ENTRY_BYTES as u64;
    let table = usize::try_from(needed)
        .ok()
        .and_then(|needed| rest.get(..needed))
        .ok_or(DrcovError::BlockTableTruncated {
            count,
            needed,
            available: rest.len(),
        })?;
    // `table` holds `count` entries, so this is at most the input's size.
    let mut blocks = Vec::with_capacity(count as usize);
    let (mut unknown, mut empty, mut first_empty) = (0u32, 0u32, None);
    let (entries, _) = table.as_chunks::<BLOCK_ENTRY_BYTES>();
    for (index, entry) in (0..count).zip(entries) {
        if index.is_multiple_of(BLOCK_CANCEL_STRIDE) {
            cancel.check()?;
        }
        let start = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let size = u16::from_le_bytes([entry[4], entry[5]]);
        let module = u16::from_le_bytes([entry[6], entry[7]]);
        let offset = table_offset + index as usize * BLOCK_ENTRY_BYTES;
        if module == UNKNOWN_MODULE {
            unknown += 1;
            continue;
        }
        let Some(&extent) = extents.get(usize::from(module)) else {
            return Err(DrcovError::BadBlockModule {
                index,
                offset,
                module,
                modules: extents.len(),
            });
        };
        if size == 0 {
            empty += 1;
            first_empty.get_or_insert(index);
            continue;
        }
        if u64::from(start) + u64::from(size) > extent {
            return Err(DrcovError::BlockOutsideModule {
                index,
                offset,
                module,
                start,
                size,
                extent,
            });
        }
        blocks.push(DrcovBlock {
            module,
            start,
            size,
        });
    }
    if unknown > 0 {
        diagnostics.push(Diagnostic::UnknownModuleBlocks { count: unknown });
    }
    if let Some(first_index) = first_empty {
        diagnostics.push(Diagnostic::EmptyBlocks {
            count: empty,
            first_index,
        });
    }
    if rest.len() > table.len() {
        diagnostics.push(Diagnostic::TrailingBytes {
            offset: table_offset + table.len(),
            count: rest.len() - table.len(),
        });
    }
    Ok(blocks)
}

fn trim_start(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
}

fn trim(bytes: &[u8]) -> &[u8] {
    let mut bytes = trim_start(bytes);
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

fn split_once<'a>(bytes: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes
        .windows(separator.len())
        .position(|window| window == separator)?;
    Some((&bytes[..at], &bytes[at + separator.len()..]))
}

/// Decimal digits only, as DynamoRIO prints `%u`.
fn decimal(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |value, &digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u32::from(digit - b'0'))
    })
}

/// Hex digits with an optional `0x`: DynamoRIO prints pointers with it and
/// segment offsets without.
fn hex_u64(text: &[u8]) -> Option<u64> {
    let digits = text
        .strip_prefix(b"0x")
        .or_else(|| text.strip_prefix(b"0X"))
        .unwrap_or(text);
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &digit| {
        let nibble = char::from(digit).to_digit(16)?;
        value.checked_mul(16)?.checked_add(u64::from(nibble))
    })
}

fn hex_u32(text: &[u8]) -> Option<u32> {
    u32::try_from(hex_u64(text)?).ok()
}

/// Text with invalid UTF-8 replaced and control characters escaped, so a
/// label cannot carry them.
fn label(bytes: &[u8]) -> String {
    let mut text = String::new();
    for character in String::from_utf8_lossy(bytes).chars() {
        if character.is_control() {
            text.extend(character.escape_unicode());
        } else {
            text.push(character);
        }
    }
    text
}

mod hex {
    use serde::Serializer;

    pub(super) fn u64<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{value:#x}"))
    }

    pub(super) fn opt_u64<S: Serializer>(
        value: &Option<u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => u64(value, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn opt_u32<S: Serializer>(
        value: &Option<u32>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        opt_u64(&value.map(u64::from), serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mutations as mutations;
    use std::cell::Cell;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("../tests/fixtures/drcov/", $name))
        };
    }

    const WINDOWS: &[u8] = fixture!("windows_x64_v3.drcov");
    const WINDOWS_CRLF: &[u8] = fixture!("windows_x64_v3_crlf.drcov");
    const LINUX: &[u8] = fixture!("linux_x64_segments_v3.drcov");
    const V2: &[u8] = fixture!("windows_v2.drcov");
    const TRUNCATED_MODULE_TABLE: &[u8] = fixture!("truncated_module_table.drcov");
    const MODULE_COUNT_BEYOND_DATA: &[u8] = fixture!("module_count_beyond_data.drcov");
    const TRUNCATED_BLOCK_TABLE: &[u8] = fixture!("truncated_block_table.drcov");
    const BLOCK_COUNT_BEYOND_DATA: &[u8] = fixture!("block_count_beyond_data.drcov");
    const BLOCK_BAD_MODULE_ID: &[u8] = fixture!("block_bad_module_id.drcov");
    const DUPLICATE_MODULE_ID: &[u8] = fixture!("duplicate_module_id.drcov");
    const MODULE_ID_GAP: &[u8] = fixture!("module_id_gap.drcov");
    const TEXT_BLOCK_TABLE: &[u8] = fixture!("text_block_table.drcov");

    /// The Windows fixture's six block entries and where they start.
    const WINDOWS_ENTRIES: usize = 6;
    const WINDOWS_TABLE: usize = WINDOWS.len() - WINDOWS_ENTRIES * BLOCK_ENTRY_BYTES;

    fn open(bytes: &[u8]) -> Result<DrcovCoverage, DrcovError> {
        read(bytes, Limits::DEFAULT, Cancellation::NEVER)
    }

    fn open_with(bytes: &[u8], limits: Limits) -> Result<DrcovCoverage, DrcovError> {
        read(bytes, limits, Cancellation::NEVER)
    }

    fn limits(change: fn(&mut Limits)) -> Limits {
        let mut limits = Limits::DEFAULT;
        change(&mut limits);
        limits
    }

    /// `bytes` with the one occurrence of `from` replaced by `to`.
    fn edit(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
        let from = from.as_bytes();
        let hits: Vec<usize> = (0..bytes.len())
            .filter(|&at| bytes[at..].starts_with(from))
            .collect();
        assert_eq!(hits.len(), 1, "{:?}", String::from_utf8_lossy(from));
        let mut out = bytes[..hits[0]].to_vec();
        out.extend_from_slice(to.as_bytes());
        out.extend_from_slice(&bytes[hits[0] + from.len()..]);
        out
    }

    /// `bytes` with entry `index` of its final `entries`-entry block table
    /// replaced by `(start, size, module)`.
    fn with_block(bytes: &[u8], entries: usize, index: usize, entry: (u32, u16, u16)) -> Vec<u8> {
        let at = bytes.len() - (entries - index) * BLOCK_ENTRY_BYTES;
        let mut out = bytes.to_vec();
        out[at..at + 4].copy_from_slice(&entry.0.to_le_bytes());
        out[at + 4..at + 6].copy_from_slice(&entry.1.to_le_bytes());
        out[at + 6..at + 8].copy_from_slice(&entry.2.to_le_bytes());
        out
    }

    fn block(module: u16, start: u32, size: u16) -> DrcovBlock {
        DrcovBlock {
            module,
            start,
            size,
        }
    }

    fn executed(module: u16, offset: u64, size: u16, records: u32) -> ExecutedBlock {
        ExecutedBlock {
            module,
            offset,
            size,
            records,
        }
    }

    fn offsets(coverage: &DrcovCoverage) -> Vec<(u16, u64)> {
        coverage
            .blocks
            .iter()
            .map(|block| coverage.module_offset(block).unwrap())
            .map(|at| (at.module, at.offset))
            .collect()
    }

    fn windows_module(
        id: u16,
        range: (u64, u64),
        entry: u64,
        stamps: (u32, u32),
        path: &str,
    ) -> DrcovModule {
        DrcovModule {
            id,
            containing_id: id,
            start: range.0,
            end: range.1,
            entry: Some(entry),
            offset: Some(0),
            preferred_base: Some(if id == 0 {
                0x1_4000_0000
            } else {
                0x1_8000_0000
            }),
            checksum: Some(stamps.0),
            timestamp: Some(stamps.1),
            path: path.into(),
        }
    }

    fn windows_modules() -> Vec<DrcovModule> {
        vec![
            windows_module(
                0,
                (0x7FF6_B9D1_0000, 0x7FF6_B9D1_7000),
                0x7FF6_B9D1_1234,
                (0xC1A5, 0x6543_210F),
                r"C:\work\sample, with comma.exe",
            ),
            windows_module(
                1,
                (0x7FFD_2A5D_0000, 0x7FFD_2A7E_8000),
                0,
                (0x0021_B6F3, 0x1E6C_4D2A),
                r"C:\Windows\SYSTEM32\ntdll.dll",
            ),
            windows_module(
                2,
                (0x7FFD_2901_0000, 0x7FFD_290C_D000),
                0x7FFD_2902_7C50,
                (0x000C_5E2B, 0x9F2B_1C0D),
                r"C:\Windows\System32\KERNEL32.DLL",
            ),
        ]
    }

    fn windows_blocks() -> Vec<DrcovBlock> {
        vec![
            block(0, 0x100A, 5),
            block(0, 0x1010, 12),
            block(0, 0x1010, 12),
            block(2, 0x2000, 3),
            block(1, 0x9_F2C0, 7),
        ]
    }

    #[test]
    fn reads_the_windows_version_3_fixture() {
        // The first entry starts with 0x0A, a line feed, right after the
        // `BB Table` line's own line feed.
        assert_eq!(WINDOWS[WINDOWS_TABLE - 1], b'\n');
        assert_eq!(WINDOWS[WINDOWS_TABLE], b'\n');
        let coverage = open(WINDOWS).unwrap();
        assert_eq!(coverage.version, VERSION_SEGMENT_OFFSETS);
        assert_eq!(coverage.flavor, Flavor::Drcov);
        assert_eq!(coverage.module_table_version, 5);
        assert_eq!(
            coverage.columns,
            [
                Column::Id,
                Column::ContainingId,
                Column::Start,
                Column::End,
                Column::Entry,
                Column::Offset,
                Column::PreferredBase,
                Column::Checksum,
                Column::Timestamp,
                Column::Path,
            ]
        );
        assert_eq!(coverage.modules, windows_modules());
        assert_eq!(coverage.block_entries, 6);
        assert_eq!(coverage.blocks, windows_blocks());
        assert_eq!(
            coverage.diagnostics,
            [Diagnostic::UnknownModuleBlocks { count: 1 }]
        );
        assert!(!coverage.modules.iter().any(DrcovModule::is_segment));
        assert_eq!(coverage.modules[2].size(), 0xB_D000);
    }

    #[test]
    fn executed_merges_repeated_entries_in_module_order() {
        let coverage = open(WINDOWS).unwrap();
        assert_eq!(
            coverage.executed(),
            [
                executed(0, 0x100A, 5, 1),
                executed(0, 0x1010, 12, 2),
                executed(1, 0x9_F2C0, 7, 1),
                executed(2, 0x2000, 3, 1),
            ]
        );
    }

    #[test]
    fn crlf_headers_read_like_lf_with_a_diagnostic() {
        assert_eq!(WINDOWS_CRLF.len(), WINDOWS.len() + 8);
        assert!(WINDOWS_CRLF.ends_with(&WINDOWS[WINDOWS_TABLE..]));
        let coverage = open(WINDOWS_CRLF).unwrap();
        assert_eq!(coverage.modules, windows_modules());
        assert_eq!(coverage.blocks, windows_blocks());
        assert_eq!(
            coverage.diagnostics,
            [
                Diagnostic::CrlfLineEnds { lines: 8 },
                Diagnostic::UnknownModuleBlocks { count: 1 },
            ]
        );
        // One CR LF line among LF lines.
        let mixed = edit(WINDOWS, "DRCOV FLAVOR: drcov\n", "DRCOV FLAVOR: drcov\r\n");
        let coverage = open(&mixed).unwrap();
        assert_eq!(coverage.blocks, windows_blocks());
        assert_eq!(
            coverage.diagnostics[0],
            Diagnostic::CrlfLineEnds { lines: 1 }
        );
    }

    #[test]
    fn reads_linux_segments_and_resolves_module_offsets() {
        let coverage = open(LINUX).unwrap();
        assert_eq!(coverage.flavor, Flavor::Drcov64);
        assert_eq!(coverage.module_table_version, 4);
        assert_eq!(
            coverage.columns,
            [
                Column::Id,
                Column::ContainingId,
                Column::Start,
                Column::End,
                Column::Entry,
                Column::Offset,
                Column::Path,
            ]
        );
        let segment = DrcovModule {
            id: 1,
            containing_id: 0,
            start: 0x5555_5555_6000,
            end: 0x5555_5555_8000,
            entry: Some(0x5555_5555_5060),
            offset: Some(0x2000),
            preferred_base: None,
            checksum: None,
            timestamp: None,
            path: "/opt/app/bin/app".into(),
        };
        assert_eq!(coverage.modules[1], segment);
        assert!(coverage.modules[1].is_segment());
        assert_eq!(coverage.modules[0].containing_id, 0);
        assert_eq!(coverage.modules[2].containing_id, 2);
        // The tab in the path is escaped.
        assert_eq!(coverage.modules[2].path, "/opt/app/lib/lib\\u{9}tab.so");
        assert_eq!(
            coverage.blocks,
            [block(0, 0x60, 4), block(1, 0x10, 8), block(2, 0x1FF8, 8)]
        );
        // Version 3: the segment's block is 0x2000 past the module start.
        assert_eq!(offsets(&coverage), [(0, 0x60), (0, 0x2010), (2, 0x1FF8)]);
        assert_eq!(
            coverage.executed(),
            [
                executed(0, 0x60, 4, 1),
                executed(0, 0x2010, 8, 1),
                executed(2, 0x1FF8, 8, 1),
            ]
        );
        assert!(coverage.diagnostics.is_empty());
        // The last block ends exactly at its module's end; one more byte is out.
        let past = with_block(LINUX, 3, 2, (0x1FF9, 8, 2));
        assert!(matches!(
            open(&past),
            Err(DrcovError::BlockOutsideModule {
                index: 2,
                module: 2,
                start: 0x1FF9,
                size: 8,
                extent: 0x2000,
                ..
            })
        ));
    }

    #[test]
    fn reads_version_2_offsets_from_the_module_base() {
        let coverage = open(V2).unwrap();
        assert_eq!(coverage.version, VERSION_MODULE_OFFSETS);
        assert_eq!(coverage.module_table_version, 2);
        // Version 2 tables call the start column `base`.
        assert_eq!(
            coverage.columns,
            [
                Column::Id,
                Column::Start,
                Column::End,
                Column::Entry,
                Column::Checksum,
                Column::Timestamp,
                Column::Path,
            ]
        );
        assert_eq!(
            coverage.modules[0],
            DrcovModule {
                id: 0,
                containing_id: 0,
                start: 0x40_0000,
                end: 0x40_5000,
                entry: Some(0x40_1000),
                offset: None,
                preferred_base: None,
                checksum: Some(0),
                timestamp: Some(0x4CE7_979D),
                path: r"C:\old\app.exe".into(),
            }
        );
        assert_eq!(coverage.modules[1].path, r"C:\Windows\system32\ntdll.dll");
        assert_eq!(
            coverage.blocks,
            [block(0, 0x1000, 6), block(0, 0x4FFA, 6), block(1, 0x123, 2)]
        );
        assert_eq!(offsets(&coverage), [(0, 0x1000), (0, 0x4FFA), (1, 0x123)]);
        let past = with_block(V2, 3, 1, (0x4FFB, 6, 0));
        assert!(matches!(
            open(&past),
            Err(DrcovError::BlockOutsideModule {
                index: 1,
                extent: 0x5000,
                ..
            })
        ));
    }

    #[test]
    fn version_decides_what_a_segment_offset_is_relative_to() {
        // The segmented table read as version 2: offsets are from the module
        // base, and a block may reach across all of the module's segments.
        let v2 = edit(LINUX, "DRCOV VERSION: 3", "DRCOV VERSION: 2");
        let coverage = open(&v2).unwrap();
        assert_eq!(offsets(&coverage), [(0, 0x60), (0, 0x10), (2, 0x1FF8)]);
        let across = with_block(&v2, 3, 0, (0x3FFC, 4, 0));
        assert_eq!(open(&across).unwrap().blocks[0], block(0, 0x3FFC, 4));
        let beyond = with_block(&v2, 3, 1, (0x3FFD, 4, 1));
        assert!(matches!(
            open(&beyond),
            Err(DrcovError::BlockOutsideModule {
                index: 1,
                extent: 0x4000,
                ..
            })
        ));
        // Version 3 bounds the same block by its 0x2000-byte entry.
        let v3 = with_block(LINUX, 3, 0, (0x3FFC, 4, 0));
        assert!(matches!(
            open(&v3),
            Err(DrcovError::BlockOutsideModule {
                index: 0,
                extent: 0x2000,
                ..
            })
        ));
    }

    #[test]
    fn truncated_module_tables_are_rejected() {
        assert!(matches!(
            open(TRUNCATED_MODULE_TABLE),
            Err(DrcovError::ModuleTableShort {
                line: 7,
                expected: 3,
                found: 2,
            })
        ));
        assert!(matches!(
            open(MODULE_COUNT_BEYOND_DATA),
            Err(DrcovError::ModuleTableShort {
                line: 8,
                expected: 60000,
                found: 3,
            })
        ));
        // A module line cut before its line feed.
        let header_end = WINDOWS_TABLE - "BB Table: 6 bbs\n".len();
        assert!(matches!(
            open(&WINDOWS[..header_end - 10]),
            Err(DrcovError::Unterminated { line: 7 })
        ));
        // The file ends where the block table header belongs.
        assert!(matches!(
            open(&WINDOWS[..header_end]),
            Err(DrcovError::UnexpectedEnd {
                line: 8,
                expected: BLOCK_TABLE_FORM,
            })
        ));
        // More module lines than the count: line 7 is not the block header.
        assert!(matches!(
            open(&edit(WINDOWS, "count 3", "count 2")),
            Err(DrcovError::BadLine {
                line: 7,
                expected: BLOCK_TABLE_FORM,
            })
        ));
    }

    #[test]
    fn truncated_block_tables_are_rejected() {
        assert!(matches!(
            open(TRUNCATED_BLOCK_TABLE),
            Err(DrcovError::BlockTableTruncated {
                count: 6,
                needed: 48,
                available: 43,
            })
        ));
        assert!(matches!(
            open(BLOCK_COUNT_BEYOND_DATA),
            Err(DrcovError::BlockTableTruncated {
                count: 1000,
                needed: 8000,
                available: 16,
            })
        ));
        // Every cut inside the binary table fails the same way.
        for cut in WINDOWS_TABLE..WINDOWS.len() {
            assert!(
                matches!(
                    open(&WINDOWS[..cut]),
                    Err(DrcovError::BlockTableTruncated { count: 6, needed: 48, available })
                        if available == cut - WINDOWS_TABLE
                ),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn bad_and_duplicate_module_ids_are_rejected() {
        assert!(matches!(
            open(BLOCK_BAD_MODULE_ID),
            Err(DrcovError::BadBlockModule {
                index: 2,
                offset,
                module: 3,
                modules: 3,
            }) if offset == WINDOWS_TABLE + 2 * BLOCK_ENTRY_BYTES
        ));
        assert!(matches!(
            open(DUPLICATE_MODULE_ID),
            Err(DrcovError::DuplicateModuleId { line: 7, id: 1 })
        ));
        assert!(matches!(
            open(MODULE_ID_GAP),
            Err(DrcovError::ModuleIdMismatch {
                line: 6,
                expected: 1,
                found: 2,
            })
        ));
        // 0xFFFE is a module id, not the unknown marker, and this table
        // lacks it.
        let near = with_block(WINDOWS, WINDOWS_ENTRIES, 0, (0x100A, 5, 0xFFFE));
        assert!(matches!(
            open(&near),
            Err(DrcovError::BadBlockModule {
                index: 0,
                module: 0xFFFE,
                ..
            })
        ));
    }

    #[test]
    fn containing_ids_must_name_the_entries_just_before() {
        assert!(matches!(
            open(&edit(LINUX, "  1,   0,", "  1,   2,")),
            Err(DrcovError::BadContainingId {
                line: 6,
                id: 1,
                containing_id: 2,
            })
        ));
        // Entry 2 follows entry 1, which belongs to module 1, not module 0.
        assert!(matches!(
            open(&edit(WINDOWS, "  2,   2,", "  2,   0,")),
            Err(DrcovError::BadContainingId {
                line: 7,
                id: 2,
                containing_id: 0,
            })
        ));
        // A third segment of module 0 right after its second is fine.
        let third = edit(LINUX, "  2,   2,", "  2,   0,");
        assert_eq!(open(&third).unwrap().modules[2].containing_id, 0);
        let below = edit(
            LINUX,
            "0x0000555555556000, 0x0000555555558000",
            "0x0000555555550000, 0x0000555555558000",
        );
        assert!(matches!(
            open(&below),
            Err(DrcovError::SegmentBeforeModule {
                line: 6,
                id: 1,
                start: 0x5555_5555_0000,
                module_start: 0x5555_5555_4000,
            })
        ));
    }

    #[test]
    fn text_block_tables_are_rejected() {
        assert!(matches!(
            open(TEXT_BLOCK_TABLE),
            Err(DrcovError::TextBlockTable { line: 9 })
        ));
        let empty = edit(TEXT_BLOCK_TABLE, "BB Table: 2 bbs", "BB Table: 0 bbs");
        assert!(matches!(
            open(&empty),
            Err(DrcovError::TextBlockTable { line: 9 })
        ));
    }

    #[test]
    fn header_versions_follow_dynamorio() {
        for version in [1, 4] {
            let bytes = edit(
                WINDOWS,
                "DRCOV VERSION: 3",
                &format!("DRCOV VERSION: {version}"),
            );
            assert!(matches!(
                open(&bytes),
                Err(DrcovError::UnsupportedVersion { version: found }) if found == version
            ));
        }
        assert!(matches!(
            open(&edit(WINDOWS, "DRCOV VERSION: 3", "DRCOV VERSION: three")),
            Err(DrcovError::BadLine {
                line: 1,
                expected: VERSION_FORM,
            })
        ));
        assert!(matches!(
            open(&edit(WINDOWS, "FLAVOR: drcov", "FLAVOR: drcov-cbr")),
            Err(DrcovError::UnsupportedFlavor { flavor }) if flavor == "drcov-cbr"
        ));
        assert!(matches!(
            open(&edit(WINDOWS, "FLAVOR: drcov", "FLAVOR: drcov-32")),
            Ok(DrcovCoverage {
                flavor: Flavor::Drcov32,
                ..
            })
        ));
        for (to, version) in [
            ("Module Table: 3", 1),
            ("Module Table: version 1, count 3", 1),
            ("Module Table: version 6, count 3", 6),
        ] {
            assert!(matches!(
                open(&edit(WINDOWS, "Module Table: version 5, count 3", to)),
                Err(DrcovError::UnsupportedModuleTableVersion { version: found })
                    if found == version
            ));
        }
        assert!(matches!(
            open(&edit(WINDOWS, "version 5, count 3", "version 5 count 3")),
            Err(DrcovError::BadLine {
                line: 3,
                expected: MODULE_TABLE_FORM,
            })
        ));
        for bytes in [
            &b""[..],
            b"drcov version: 3\n",
            b"MDMP",
            b"DRCOV VERSION:3\n",
        ] {
            assert!(matches!(open(bytes), Err(DrcovError::NotDrcov)));
            assert!(!is_drcov(bytes));
        }
        assert!(is_drcov(WINDOWS));
        assert!(matches!(
            open(b"DRCOV VERSION: 3\n"),
            Err(DrcovError::UnexpectedEnd {
                line: 2,
                expected: FLAVOR_FORM,
            })
        ));
        assert!(matches!(
            open(b"DRCOV VERSION: 3"),
            Err(DrcovError::Unterminated { line: 1 })
        ));
    }

    #[test]
    fn columns_are_keyed_by_name_and_checked() {
        let error = |bytes: Vec<u8>| open(&bytes).unwrap_err();
        assert!(matches!(
            error(edit(WINDOWS, "offset, preferred_base,", "offset, (custom fields),")),
            DrcovError::UnknownColumn { line: 4, name } if name == "(custom fields)"
        ));
        assert!(matches!(
            error(edit(
                WINDOWS,
                "containing_id, start,",
                "containing_id, base, start,"
            )),
            DrcovError::DuplicateColumn {
                line: 4,
                column: Column::Start,
            }
        ));
        assert!(matches!(
            error(edit(WINDOWS, "timestamp, path", "path, timestamp")),
            DrcovError::PathNotLast { line: 4 }
        ));
        assert!(matches!(
            error(edit(WINDOWS, "start, end, entry", "start, entry")),
            DrcovError::MissingColumn {
                line: 4,
                column: Column::End,
            }
        ));
        // Version 3 and later tables need containing_id; version 2 does not.
        assert!(matches!(
            error(edit(WINDOWS, "id, containing_id, start", "id, start")),
            DrcovError::MissingColumn {
                line: 4,
                column: Column::ContainingId,
            }
        ));
        assert!(matches!(
            error(edit(WINDOWS, "Columns: ", "Kolumns: ")),
            DrcovError::BadLine {
                line: 4,
                expected: COLUMNS_FORM,
            }
        ));
        // A Columns line that drops `entry` shifts the values one column:
        // the preferred base lands in `checksum` and is too wide for it.
        assert!(matches!(
            error(edit(WINDOWS, "end, entry, offset", "end, offset")),
            DrcovError::BadNumber {
                line: 5,
                column: Column::Checksum,
            }
        ));
        // Columns in another order are read by name.
        let reordered = edit(
            V2,
            "Columns: id, base, end, entry, checksum, timestamp, path",
            "Columns: id, base, end, entry, timestamp, checksum, path",
        );
        let coverage = open(&reordered).unwrap();
        assert_eq!(coverage.modules[0].checksum, Some(0x4CE7_979D));
        assert_eq!(coverage.modules[0].timestamp, Some(0));
    }

    #[test]
    fn module_fields_are_checked() {
        let line_6 = "  1,   1, 0x00007ffd2a5d0000, 0x00007ffd2a7e8000,";
        let cut = edit(WINDOWS, line_6, "  1,   1, 0x00007ffd2a5d0000\n");
        // The cut leaves the rest of line 6 as a line of its own, but line 6
        // itself is short first.
        assert!(matches!(
            open(&cut),
            Err(DrcovError::ShortModuleLine {
                line: 6,
                fields: 3,
                columns: 10,
            })
        ));
        for start in ["0x00007ffd2a5d000g", "0x", "0x10000000000000000", "-1"] {
            assert!(
                matches!(
                    open(&edit(WINDOWS, "0x00007ffd2a5d0000", start)),
                    Err(DrcovError::BadNumber {
                        line: 6,
                        column: Column::Start,
                    })
                ),
                "{start}"
            );
        }
        assert!(matches!(
            open(&edit(WINDOWS, "  1,   1,", "  x,   1,")),
            Err(DrcovError::BadNumber {
                line: 6,
                column: Column::Id,
            })
        ));
        assert!(matches!(
            open(&edit(WINDOWS, "0x00007ff6b9d17000", "0x00007ff6b9d10000")),
            Err(DrcovError::BadModuleRange {
                line: 5,
                start: 0x7FF6_B9D1_0000,
                end: 0x7FF6_B9D1_0000,
            })
        ));
        // Overlapping entries are legal: a module unloaded and another
        // loaded at its address both stay in the table.
        let overlap = edit(
            WINDOWS,
            "0x00007ffd29010000, 0x00007ffd290cd000",
            "0x00007ffd2a5d0000, 0x00007ffd2a68d000",
        );
        assert_eq!(open(&overlap).unwrap().modules[2].start, 0x7FFD_2A5D_0000);
        // Paths are labels: invalid UTF-8 replaced, controls escaped.
        let mut odd = edit(WINDOWS, r"C:\Windows\SYSTEM32\ntdll.dll", "C:\\a\u{1b}[31m");
        let at = odd.windows(3).position(|w| w == b"[31").unwrap();
        odd.insert(at, 0xFF);
        let path = &open(&odd).unwrap().modules[1].path;
        assert_eq!(path, "C:\\a\\u{1b}\u{FFFD}[31m");
    }

    #[test]
    fn block_entries_are_checked() {
        let edge = with_block(WINDOWS, WINDOWS_ENTRIES, 3, (0xB_CFFD, 3, 2));
        assert_eq!(open(&edge).unwrap().blocks[3], block(2, 0xB_CFFD, 3));
        let past = with_block(WINDOWS, WINDOWS_ENTRIES, 3, (0xB_CFFE, 3, 2));
        assert!(matches!(
            open(&past),
            Err(DrcovError::BlockOutsideModule {
                index: 3,
                offset,
                module: 2,
                start: 0xB_CFFE,
                size: 3,
                extent: 0xB_D000,
            }) if offset == WINDOWS_TABLE + 3 * BLOCK_ENTRY_BYTES
        ));
        let empty = with_block(WINDOWS, WINDOWS_ENTRIES, 1, (0x1010, 0, 0));
        let empty = with_block(&empty, WINDOWS_ENTRIES, 4, (0x9_F2C0, 0, 1));
        let coverage = open(&empty).unwrap();
        assert_eq!(
            coverage.blocks,
            [
                block(0, 0x100A, 5),
                block(0, 0x1010, 12),
                block(2, 0x2000, 3)
            ]
        );
        assert_eq!(coverage.block_entries, 6);
        assert_eq!(
            coverage.diagnostics,
            [
                Diagnostic::UnknownModuleBlocks { count: 1 },
                Diagnostic::EmptyBlocks {
                    count: 2,
                    first_index: 1,
                },
            ]
        );
        let mut trailing = WINDOWS.to_vec();
        trailing.extend_from_slice(&[0xAA; 5]);
        let coverage = open(&trailing).unwrap();
        assert_eq!(coverage.blocks, windows_blocks());
        assert_eq!(
            coverage.diagnostics[1],
            Diagnostic::TrailingBytes {
                offset: WINDOWS.len(),
                count: 5,
            }
        );
        let none = edit(WINDOWS, "BB Table: 6 bbs", "BB Table: 0 bbs");
        let coverage = open(&none).unwrap();
        assert!(coverage.blocks.is_empty());
        assert_eq!(coverage.block_entries, 0);
        assert_eq!(
            coverage.diagnostics,
            [Diagnostic::TrailingBytes {
                offset: WINDOWS_TABLE,
                count: 48,
            }]
        );
    }

    #[test]
    fn limits_are_checked_before_allocation() {
        assert!(matches!(
            open_with(WINDOWS, limits(|limits| limits.modules = 2)),
            Err(DrcovError::LimitExceeded {
                kind: LimitKind::Modules,
                count: 3,
                limit: 2,
            })
        ));
        // Ids stop below 0xFFFF whatever the limit says.
        assert!(matches!(
            open_with(
                &edit(WINDOWS, "count 3", "count 65536"),
                limits(|limits| limits.modules = usize::MAX)
            ),
            Err(DrcovError::LimitExceeded {
                kind: LimitKind::Modules,
                count: 65536,
                limit: MAX_MODULES,
            })
        ));
        assert!(matches!(
            open_with(WINDOWS, limits(|limits| limits.blocks = 5)),
            Err(DrcovError::LimitExceeded {
                kind: LimitKind::Blocks,
                count: 6,
                limit: 5,
            })
        ));
        assert!(matches!(
            open(&edit(
                WINDOWS,
                "BB Table: 6 bbs",
                "BB Table: 4294967295 bbs"
            )),
            Err(DrcovError::LimitExceeded {
                kind: LimitKind::Blocks,
                count: 4_294_967_295,
                ..
            })
        ));
        assert!(matches!(
            open(&edit(
                WINDOWS,
                "BB Table: 6 bbs",
                "BB Table: 4294967296 bbs"
            )),
            Err(DrcovError::BadLine {
                line: 8,
                expected: BLOCK_TABLE_FORM,
            })
        ));
        // Line 4 (96 bytes) fits in 100; the first module line does not.
        assert!(matches!(
            open_with(WINDOWS, limits(|limits| limits.line_bytes = 100)),
            Err(DrcovError::LineTooLong {
                line: 5,
                limit: 100,
            })
        ));
        let mut long = b"DRCOV VERSION: ".to_vec();
        long.extend(std::iter::repeat_n(b'1', 10_000));
        assert!(matches!(
            open(&long),
            Err(DrcovError::LineTooLong {
                line: 1,
                limit: 8192,
            })
        ));
    }

    #[test]
    fn text_budget_counts_lines_and_escaping() {
        let controls = "\u{1}".repeat(30);
        let escaped = edit(WINDOWS, r"C:\Windows\SYSTEM32\ntdll.dll", &controls);
        // Eight text lines, each with one line feed.
        let text = escaped.len() - WINDOWS_ENTRIES * BLOCK_ENTRY_BYTES - 8;
        let open_at = |text_bytes| {
            open_with(
                &escaped,
                Limits {
                    text_bytes,
                    ..Limits::DEFAULT
                },
            )
        };
        // Each U+0001 becomes `\u{1}`: five bytes for one, four more each.
        let coverage = open_at(text + 4 * 30).unwrap();
        assert_eq!(coverage.modules[1].path, "\\u{1}".repeat(30));
        for text_bytes in [text + 4 * 30 - 1, text - 1] {
            assert!(matches!(
                open_at(text_bytes),
                Err(DrcovError::LimitExceeded {
                    kind: LimitKind::TextBytes,
                    limit,
                    ..
                }) if limit == text_bytes
            ));
        }
    }

    #[test]
    fn cancellation_reaches_the_block_loop() {
        let always = || true;
        assert!(matches!(
            read(WINDOWS, Limits::DEFAULT, Cancellation::new(&always)),
            Err(DrcovError::Cancelled(_))
        ));
        // Checks: on entry, before module 0, before block 0.
        let calls = Cell::new(0);
        let third = || {
            calls.set(calls.get() + 1);
            calls.get() >= 3
        };
        assert!(matches!(
            read(WINDOWS, Limits::DEFAULT, Cancellation::new(&third)),
            Err(DrcovError::Cancelled(_))
        ));
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn coverage_serializes_with_hex_addresses() {
        let value = serde_json::to_value(open(WINDOWS).unwrap()).unwrap();
        assert_eq!(value["flavor"], "drcov");
        assert_eq!(value["columns"][1], "containing_id");
        assert_eq!(value["modules"][0]["start"], "0x7ff6b9d10000");
        assert_eq!(value["modules"][0]["checksum"], "0xc1a5");
        assert_eq!(
            value["modules"][0]["path"],
            r"C:\work\sample, with comma.exe"
        );
        assert_eq!(value["blocks"][0]["start"], 0x100A);
        assert_eq!(value["diagnostics"][0]["kind"], "unknown_module_blocks");
        assert_eq!(value["diagnostics"][0]["count"], 1);
        let linux = serde_json::to_value(open(LINUX).unwrap()).unwrap();
        assert_eq!(linux["flavor"], "drcov-64");
        assert!(linux["modules"][0]["checksum"].is_null());
        assert!(
            Diagnostic::CrlfLineEnds { lines: 8 }
                .to_string()
                .contains("CR LF")
        );
    }

    fn check_invariants(coverage: &DrcovCoverage) {
        for (index, module) in coverage.modules.iter().enumerate() {
            assert_eq!(usize::from(module.id), index);
            assert!(module.containing_id <= module.id);
            assert!(module.end > module.start);
            assert!(module.path.chars().all(|c| !c.is_control()));
        }
        for block in &coverage.blocks {
            let module = &coverage.modules[usize::from(block.module)];
            assert!(block.size > 0);
            assert!(coverage.module_offset(block).is_some());
            if coverage.version == VERSION_SEGMENT_OFFSETS {
                assert!(u64::from(block.start) + u64::from(block.size) <= module.size());
            }
        }
        let dropped: usize = coverage
            .diagnostics
            .iter()
            .map(|diagnostic| match diagnostic {
                Diagnostic::UnknownModuleBlocks { count }
                | Diagnostic::EmptyBlocks { count, .. } => *count as usize,
                _ => 0,
            })
            .sum();
        assert_eq!(
            coverage.blocks.len() + dropped,
            coverage.block_entries as usize
        );
    }

    #[test]
    fn byte_mutations_never_panic() {
        let seeds = [WINDOWS, WINDOWS_CRLF, LINUX, V2];
        let (mut accepted, mut rejected) = (0, 0);
        for (seed_index, seed) in seeds.iter().enumerate() {
            for (case, bytes) in
                mutations::byte_mutations(seed, 4096, 0xD2C0_5EED + seed_index as u64).enumerate()
            {
                match open(&bytes) {
                    Ok(coverage) => {
                        accepted += 1;
                        check_invariants(&coverage);
                    }
                    Err(error) => {
                        rejected += 1;
                        assert!(
                            !error.to_string().is_empty(),
                            "seed {seed_index} case {case}"
                        );
                    }
                }
            }
        }
        assert!(
            accepted > 0 && rejected > 0,
            "{accepted} accepted, {rejected} rejected"
        );
    }
}
