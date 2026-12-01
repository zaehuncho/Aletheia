//! Native-API prototypes with parameter directions (T08 §4.2, §4.5, §4.12; master plan C23).
//!
//! [`prototype`] answers for the `ntdll` exports that the Win32 metadata
//! catalog behind [`crate::win32_api`] lacks: its `ntdll` rows are all `Rtl*`,
//! with no `Nt*`, `Zw*` or `Ldr*`. The rows live in one hand-written table,
//! `data/ntapi/prototypes.tsv`, which this module embeds and parses once.
//! Other tracks append to the same table instead of keeping their own (T02-M7
//! loader and memory APIs, T18-M11 `NtCreateFile` and `NtDeviceIoControlFile`,
//! T20-M11 kernel APIs; master plan D16, A14).
//!
//! Every parameter has a [`Direction`], so an API monitor knows which
//! arguments to decode at entry and which to read back at return, and an
//! `optional` flag for arguments that may be NULL. [`win64_entry_slot`] gives
//! where an argument sits at the callee's first instruction on x64.
//!
//! Every row cites a [`Source`]. `data/ntapi/provenance.json` records the
//! Windows Kits headers that the `wdk:` and `sdk:` rows were checked against
//! (with sizes and SHA-256), the one direction that deliberately differs from
//! its header's annotation, and why the `undocumented` rows have no Microsoft
//! citation. No row comes from phnt, WDK metadata or a GPL project.
//!
//! Each row also reports its [`Verification`], derived from the source, so a
//! caller sees what was checked without reading `provenance.json`: header
//! rows are [`Verification::HeaderChecked`], and `undocumented` rows, which
//! were written from knowledge and checked against no public source, are
//! [`Verification::Unverified`]. Some hooked and cloak-target APIs are among
//! the unverified rows (`LdrLoadDll`, `NtProtectVirtualMemory`,
//! `NtCreateThreadEx`, `NtGetContextThread`, `NtSetContextThread`); an API
//! monitor that decodes their arguments should say so in what it reports.
//!
//! ## Table format 1
//!
//! LF-terminated UTF-8 text of at most [`MAX_TABLE_BYTES`]. A line starting
//! with `#` is a comment. The first other line is [`HEADER`], and each later
//! line is a row of five tab-separated columns:
//!
//! | Column | Contents |
//! |---|---|
//! | `module` | Lowercase module name without extension, such as `ntdll` |
//! | `symbol` | Exported name, an ASCII identifier; rows are strictly ascending in byte order |
//! | `return` | Return type |
//! | `parameters` | `void`, or comma-separated `direction type name`, where direction is `in`, `out` or `inout`, with `_opt` appended when NULL is allowed |
//! | `source` | `wdk:<path>#<Name>`, `sdk:<path>#<Name>`, `doc:<https://learn.microsoft.com/… URL>` or `undocumented` |
//!
//! A type is an identifier followed by at most [`MAX_POINTER_DEPTH`] `*`s,
//! spelled as in the cited header (`PSIZE_T`, `PVOID*`), not in Win32
//! metadata's normalized form (`uintptr_t*`). A header citation names a
//! declaration of the symbol or of its `Nt`/`Zw` twin. In user-mode `ntdll`
//! the twins are one stub, so [`Table::get`] falls back from either prefix to
//! the other, as `aletheia/behavior.py` does, and a module may not list both.
//! Every row is `NTAPI` (`__stdcall` on x86, the Microsoft x64 convention on
//! x64).
//!
//! [`parse`] rejects anything else with a [`TableError`] that names the line.
//! It never panics, and what it allocates is bounded by the input size and
//! [`MAX_ROWS`].

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::sync::OnceLock;

const BUNDLED: &[u8] = include_bytes!("../data/ntapi/prototypes.tsv");

/// The column header row of format 1.
pub const HEADER: &str = "module\tsymbol\treturn\tparameters\tsource";
/// Largest table [`parse`] accepts, in bytes.
pub const MAX_TABLE_BYTES: usize = 1 << 20;
/// Most rows [`parse`] accepts.
pub const MAX_ROWS: usize = 4096;
/// Most parameters per row. The widest declaration in the Windows Kits
/// 10.0.26100.0 headers, `NtAccessCheckByTypeResultListAndAuditAlarmByHandle`,
/// takes 17.
pub const MAX_PARAMETERS: usize = 32;
/// Longest module, symbol, type or parameter name, in bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// Most `*`s after a type name.
pub const MAX_POINTER_DEPTH: usize = 3;
/// Longest `source` column, in bytes.
pub const MAX_SOURCE_BYTES: usize = 512;
/// Offending text kept in an error, in bytes.
const MAX_SNIPPET_BYTES: usize = 64;
const LEARN: &str = "https://learn.microsoft.com/";

/// Which way a parameter's data flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Read by the callee: decode at entry.
    In,
    /// Written by the callee through the pointer: read back at return.
    Out,
    /// Read and written: decode at entry and read back at return.
    InOut,
}

impl Direction {
    /// Whether the argument carries caller data at entry. For [`Self::Out`]
    /// it does not, but a monitor must still save the pointer argument itself
    /// at entry: RCX, RDX, R8 and R9 are volatile, so they no longer hold it
    /// at return.
    pub fn read_at_entry(self) -> bool {
        matches!(self, Self::In | Self::InOut)
    }

    /// Whether the callee writes through the argument before returning.
    pub fn read_at_return(self) -> bool {
        matches!(self, Self::Out | Self::InOut)
    }

    fn sal(self, optional: bool) -> &'static str {
        match (self, optional) {
            (Self::In, false) => "_In_",
            (Self::In, true) => "_In_opt_",
            (Self::Out, false) => "_Out_",
            (Self::Out, true) => "_Out_opt_",
            (Self::InOut, false) => "_Inout_",
            (Self::InOut, true) => "_Inout_opt_",
        }
    }
}

/// One parameter of a [`Prototype`], in declaration order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parameter {
    pub name: String,
    /// Type as spelled in the cited header, such as `PVOID*`.
    pub ty: String,
    pub direction: Direction,
    /// NULL is allowed (`_opt` in the table, `_In_opt_` and similar in SAL).
    pub optional: bool,
}

/// Which Windows Kits header set a [`Source::Header`] path is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kit {
    /// Windows Driver Kit headers (`km/…`).
    Wdk,
    /// Windows SDK headers (`um/…`, `shared/…`).
    Sdk,
}

/// What a row rests on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    /// A declaration of `declared` (the symbol or its `Nt`/`Zw` twin) in a
    /// Windows Kits header, by path under the include root that
    /// `provenance.json` records.
    Header {
        kit: Kit,
        path: String,
        declared: String,
    },
    /// A Microsoft Learn page.
    Doc { url: String },
    /// No Microsoft header or page declares the export; `provenance.json`
    /// says what the row rests on and that it is unchecked.
    Undocumented,
}

/// How far a row's signature has been checked against a public source.
/// [`parse`] derives it from the row's [`Source`], so it cannot be claimed
/// in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// A `wdk:` or `sdk:` row. Its parameter count, order, names, types,
    /// directions and optional flags were checked against the cited Windows
    /// Kits declaration, as `provenance.json` records (rerun with the ignored
    /// test `header_rows_match_the_installed_windows_kit`).
    HeaderChecked,
    /// A `doc:` row: it cites a Microsoft Learn page, which no test
    /// re-checks.
    DocumentCited,
    /// An `undocumented` row: written from knowledge of the export and
    /// checked against no public source. Its parameter names, directions and
    /// optional flags are unconfirmed, so a caller that decodes arguments
    /// from it should carry that into what it reports.
    Unverified,
}

impl Verification {
    fn of(source: &Source) -> Self {
        match source {
            Source::Header { .. } => Self::HeaderChecked,
            Source::Doc { .. } => Self::DocumentCited,
            Source::Undocumented => Self::Unverified,
        }
    }
}

/// One export's signature, with where it comes from and how far it is
/// checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prototype {
    /// Lowercase module name without extension, such as `ntdll`.
    pub module: String,
    pub symbol: String,
    pub return_type: String,
    pub parameters: Vec<Parameter>,
    pub source: Source,
    /// Whether the signature was checked against `source`. Read it before
    /// trusting a direction: every bundled `undocumented` row, among them the
    /// hooked `LdrLoadDll`, `NtProtectVirtualMemory` and `NtCreateThreadEx`
    /// and the cloak targets `NtGetContextThread` and `NtSetContextThread`,
    /// is [`Verification::Unverified`].
    pub verification: Verification,
}

impl Prototype {
    /// The one-based position and the parameter called `name`.
    pub fn parameter(&self, name: &str) -> Option<(usize, &Parameter)> {
        self.parameters
            .iter()
            .enumerate()
            .find(|(_, parameter)| parameter.name == name)
            .map(|(index, parameter)| (index + 1, parameter))
    }

    /// A C declaration with SAL directions, such as
    /// `NTSTATUS NtClose(_In_ HANDLE Handle)`.
    pub fn declaration(&self) -> String {
        let parameters = if self.parameters.is_empty() {
            "void".to_owned()
        } else {
            self.parameters
                .iter()
                .map(|parameter| {
                    format!(
                        "{} {} {}",
                        parameter.direction.sal(parameter.optional),
                        parameter.ty,
                        parameter.name
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{} {}({parameters})", self.return_type, self.symbol)
    }
}

/// An x64 integer argument register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Win64Register {
    Rcx,
    Rdx,
    R8,
    R9,
}

impl Win64Register {
    /// The lowercase register name, such as `r8`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Rcx => "rcx",
            Self::Rdx => "rdx",
            Self::R8 => "r8",
            Self::R9 => "r9",
        }
    }
}

/// Where an integer or pointer argument is at the callee's first instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntrySlot {
    Register {
        register: Win64Register,
    },
    /// `[rsp + rsp_offset]`, past the return address at `[rsp]` and the
    /// caller's 32-byte shadow space.
    Stack {
        rsp_offset: u64,
    },
}

impl fmt::Display for EntrySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Register { register } => f.write_str(register.name()),
            Self::Stack { rsp_offset } => write!(f, "[rsp+{rsp_offset:#x}]"),
        }
    }
}

/// The x64 slot of the one-based argument `position` at function entry:
/// arguments 1 to 4 in RCX, RDX, R8 and R9, argument *n* > 4 at
/// `[rsp + 0x28 + 8(n-5)]` (T08 §4.5). This holds for integer and pointer
/// arguments, which every row of the table has; floating-point arguments and
/// by-value structures follow other rules and do not occur in it. `None` for
/// position 0 and for positions whose offset would overflow.
pub fn win64_entry_slot(position: usize) -> Option<EntrySlot> {
    let register = match position {
        0 => return None,
        1 => Win64Register::Rcx,
        2 => Win64Register::Rdx,
        3 => Win64Register::R8,
        4 => Win64Register::R9,
        _ => {
            let index = u64::try_from(position - 5).ok()?;
            let rsp_offset = index.checked_mul(8)?.checked_add(0x28)?;
            return Some(EntrySlot::Stack { rsp_offset });
        }
    };
    Some(EntrySlot::Register { register })
}

/// A parsed table, rows sorted by symbol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    rows: Vec<Prototype>,
}

impl Table {
    /// The row for `symbol`, or else the row for its `Nt`/`Zw` twin. Names
    /// are case-sensitive, as export names are.
    pub fn get(&self, symbol: &str) -> Option<&Prototype> {
        self.exact(symbol)
            .or_else(|| twin(symbol).and_then(|twin| self.exact(&twin)))
    }

    /// Every row, sorted by symbol.
    pub fn rows(&self) -> &[Prototype] {
        &self.rows
    }

    /// The number of rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    fn exact(&self, symbol: &str) -> Option<&Prototype> {
        self.rows
            .binary_search_by(|row| row.symbol.as_str().cmp(symbol))
            .ok()
            .map(|index| &self.rows[index])
    }
}

/// The bundled `data/ntapi/prototypes.tsv`, parsed on first use.
pub fn bundled() -> Result<&'static Table, &'static TableError> {
    static TABLE: OnceLock<Result<Table, TableError>> = OnceLock::new();
    TABLE.get_or_init(|| parse(BUNDLED)).as_ref()
}

/// The bundled prototype of `symbol` or its `Nt`/`Zw` twin. `None` also when
/// the bundled table fails to parse, which a unit test rules out. Check
/// [`Prototype::verification`]: an [`Verification::Unverified`] row's
/// directions have not been confirmed against any public source.
pub fn prototype(symbol: &str) -> Option<&'static Prototype> {
    bundled().ok()?.get(symbol)
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TableError {
    #[error("native-API table is {size} bytes, over the {limit}-byte limit")]
    TooLarge { size: usize, limit: usize },
    #[error("native-API table is not UTF-8 (first bad byte at offset {offset})")]
    NotUtf8 { offset: usize },
    #[error("native-API table has no header row")]
    MissingHeader,
    #[error("native-API table has more than {limit} rows")]
    TooManyRows { limit: usize },
    #[error("native-API table line {line}: {problem}")]
    Line { line: usize, problem: LineProblem },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LineProblem {
    #[error("carriage return; the table is LF-only")]
    CarriageReturn,
    #[error("empty line")]
    Empty,
    #[error("the header row is not {expected:?}", expected = HEADER)]
    Header,
    #[error("{found} tab-separated columns, expected 5")]
    Columns { found: usize },
    #[error("bad module name {0:?}")]
    Module(String),
    #[error("bad symbol {0:?}")]
    Symbol(String),
    #[error("bad return type {0:?}")]
    ReturnType(String),
    #[error("more than {limit} parameters")]
    TooManyParameters { limit: usize },
    #[error("parameter {position}: {problem}")]
    Parameter {
        position: usize,
        problem: ParameterProblem,
    },
    #[error("bad source {0:?}")]
    Source(String),
    #[error("the source declares {declared}, which is neither {symbol} nor its Nt/Zw twin")]
    SourceName { symbol: String, declared: String },
    #[error("duplicate symbol {0}")]
    Duplicate(String),
    #[error("{symbol} follows {previous}; rows must be sorted by symbol")]
    Unsorted { previous: String, symbol: String },
    #[error("{symbol} and its twin {twin} are both listed for {module}")]
    Twins {
        module: String,
        symbol: String,
        twin: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParameterProblem {
    #[error("expected `direction type name`, found {0:?}")]
    Shape(String),
    #[error("bad direction {0:?}")]
    Direction(String),
    #[error("bad type {0:?}")]
    Type(String),
    #[error("bad name {0:?}")]
    Name(String),
    #[error("duplicate name {0}")]
    DuplicateName(String),
}

/// Parses a format-1 table (see the module documentation).
pub fn parse(bytes: &[u8]) -> Result<Table, TableError> {
    if bytes.len() > MAX_TABLE_BYTES {
        return Err(TableError::TooLarge {
            size: bytes.len(),
            limit: MAX_TABLE_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|error| TableError::NotUtf8 {
        offset: error.valid_up_to(),
    })?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return Err(TableError::MissingHeader);
    }
    let mut header = false;
    let mut rows: Vec<Prototype> = Vec::new();
    let mut lines = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        let number = index + 1;
        let fail = |problem| TableError::Line {
            line: number,
            problem,
        };
        if line.contains('\r') {
            return Err(fail(LineProblem::CarriageReturn));
        }
        if line.is_empty() {
            return Err(fail(LineProblem::Empty));
        }
        if line.starts_with('#') {
            continue;
        }
        if !header {
            if line != HEADER {
                return Err(fail(LineProblem::Header));
            }
            header = true;
            continue;
        }
        if rows.len() == MAX_ROWS {
            return Err(TableError::TooManyRows { limit: MAX_ROWS });
        }
        let row = parse_row(line).map_err(fail)?;
        if let Some(previous) = rows.last() {
            match previous.symbol.cmp(&row.symbol) {
                Ordering::Less => {}
                Ordering::Equal => return Err(fail(LineProblem::Duplicate(row.symbol))),
                Ordering::Greater => {
                    return Err(fail(LineProblem::Unsorted {
                        previous: previous.symbol.clone(),
                        symbol: row.symbol,
                    }));
                }
            }
        }
        rows.push(row);
        lines.push(number);
    }
    if !header {
        return Err(TableError::MissingHeader);
    }
    let table = Table { rows };
    // Sorted order puts every `Nt` row before its `Zw` twin, so checking the
    // `Zw` rows finds each pair once, at its later line.
    for (row, &line) in table.rows.iter().zip(&lines) {
        if !row.symbol.starts_with("Zw") {
            continue;
        }
        if let Some(twin) = twin(&row.symbol)
            && let Some(other) = table.exact(&twin)
            && other.module == row.module
        {
            return Err(TableError::Line {
                line,
                problem: LineProblem::Twins {
                    module: row.module.clone(),
                    symbol: row.symbol.clone(),
                    twin,
                },
            });
        }
    }
    Ok(table)
}

fn parse_row(line: &str) -> Result<Prototype, LineProblem> {
    let mut columns = line.split('\t');
    let (Some(module), Some(symbol), Some(return_type), Some(parameters), Some(source), None) = (
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
    ) else {
        return Err(LineProblem::Columns {
            found: line.split('\t').count(),
        });
    };
    if !is_module(module) {
        return Err(LineProblem::Module(snippet(module)));
    }
    if !is_identifier(symbol) {
        return Err(LineProblem::Symbol(snippet(symbol)));
    }
    if !is_type(return_type) {
        return Err(LineProblem::ReturnType(snippet(return_type)));
    }
    let parameters = parse_parameters(parameters)?;
    let source = parse_source(source, symbol)?;
    Ok(Prototype {
        module: module.to_owned(),
        symbol: symbol.to_owned(),
        return_type: return_type.to_owned(),
        parameters,
        verification: Verification::of(&source),
        source,
    })
}

fn parse_parameters(field: &str) -> Result<Vec<Parameter>, LineProblem> {
    if field == "void" {
        return Ok(Vec::new());
    }
    let mut parameters: Vec<Parameter> = Vec::new();
    for (index, part) in field.split(',').enumerate() {
        let position = index + 1;
        if position > MAX_PARAMETERS {
            return Err(LineProblem::TooManyParameters {
                limit: MAX_PARAMETERS,
            });
        }
        let fail = |problem| LineProblem::Parameter { position, problem };
        let parameter = parse_parameter(part).map_err(fail)?;
        if parameters.iter().any(|seen| seen.name == parameter.name) {
            return Err(fail(ParameterProblem::DuplicateName(parameter.name)));
        }
        parameters.push(parameter);
    }
    Ok(parameters)
}

fn parse_parameter(part: &str) -> Result<Parameter, ParameterProblem> {
    let mut tokens = part.split_ascii_whitespace();
    let (Some(direction), Some(ty), Some(name), None) =
        (tokens.next(), tokens.next(), tokens.next(), tokens.next())
    else {
        return Err(ParameterProblem::Shape(snippet(part.trim())));
    };
    let (direction, optional) = match direction {
        "in" => (Direction::In, false),
        "in_opt" => (Direction::In, true),
        "out" => (Direction::Out, false),
        "out_opt" => (Direction::Out, true),
        "inout" => (Direction::InOut, false),
        "inout_opt" => (Direction::InOut, true),
        other => return Err(ParameterProblem::Direction(snippet(other))),
    };
    if !is_type(ty) {
        return Err(ParameterProblem::Type(snippet(ty)));
    }
    if !is_identifier(name) {
        return Err(ParameterProblem::Name(snippet(name)));
    }
    Ok(Parameter {
        name: name.to_owned(),
        ty: ty.to_owned(),
        direction,
        optional,
    })
}

fn parse_source(field: &str, symbol: &str) -> Result<Source, LineProblem> {
    let bad = || LineProblem::Source(snippet(field));
    if field.len() > MAX_SOURCE_BYTES {
        return Err(bad());
    }
    if field == "undocumented" {
        return Ok(Source::Undocumented);
    }
    if let Some(url) = field.strip_prefix("doc:") {
        let page = url.strip_prefix(LEARN).ok_or_else(bad)?;
        if page.is_empty() || !url.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(bad());
        }
        return Ok(Source::Doc {
            url: url.to_owned(),
        });
    }
    let (kit, reference) = if let Some(reference) = field.strip_prefix("wdk:") {
        (Kit::Wdk, reference)
    } else if let Some(reference) = field.strip_prefix("sdk:") {
        (Kit::Sdk, reference)
    } else {
        return Err(bad());
    };
    let (path, declared) = reference.rsplit_once('#').ok_or_else(bad)?;
    if !is_header_path(path) || !is_identifier(declared) {
        return Err(bad());
    }
    if declared != symbol && twin(symbol).as_deref() != Some(declared) {
        return Err(LineProblem::SourceName {
            symbol: symbol.to_owned(),
            declared: declared.to_owned(),
        });
    }
    Ok(Source::Header {
        kit,
        path: path.to_owned(),
        declared: declared.to_owned(),
    })
}

/// `NtX` for `ZwX` and the reverse.
fn twin(symbol: &str) -> Option<String> {
    let (prefix, rest) = symbol.split_at_checked(2)?;
    if rest.is_empty() {
        return None;
    }
    match prefix {
        "Nt" => Some(format!("Zw{rest}")),
        "Zw" => Some(format!("Nt{rest}")),
        _ => None,
    }
}

fn is_identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_type(text: &str) -> bool {
    let base = text.trim_end_matches('*');
    text.len() - base.len() <= MAX_POINTER_DEPTH && is_identifier(base)
}

fn is_module(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_NAME_BYTES
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// A relative `/`-separated path ending in `.h`, with no empty, `.` or `..`
/// segment.
fn is_header_path(path: &str) -> bool {
    path.ends_with(".h")
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
}

fn snippet(text: &str) -> String {
    if text.len() <= MAX_SNIPPET_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_SNIPPET_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    const PROVENANCE: &str = include_str!("../data/ntapi/provenance.json");
    const ROW_CLOSE: &str = "ntdll\tNtClose\tNTSTATUS\tin HANDLE Handle\tsdk:um/winternl.h#NtClose";

    fn table() -> &'static Table {
        bundled().unwrap_or_else(|error| panic!("bundled table: {error}"))
    }

    fn row(symbol: &str) -> &'static Prototype {
        prototype(symbol).unwrap_or_else(|| panic!("no row for {symbol}"))
    }

    /// Position, entry slot and direction of `parameter` in `symbol`.
    fn slot(symbol: &str, parameter: &str) -> (usize, String, Direction) {
        let (position, found) = row(symbol)
            .parameter(parameter)
            .unwrap_or_else(|| panic!("{symbol} has no parameter {parameter}"));
        let slot = win64_entry_slot(position).expect("positions start at 1");
        (position, slot.to_string(), found.direction)
    }

    fn direction_token(parameter: &Parameter) -> String {
        let base = match parameter.direction {
            Direction::In => "in",
            Direction::Out => "out",
            Direction::InOut => "inout",
        };
        if parameter.optional {
            format!("{base}_opt")
        } else {
            base.to_owned()
        }
    }

    #[test]
    fn live_argument_slots_match_behavior_py_and_unpack_rs() {
        let s = |text: &str| text.to_owned();
        // aletheia/behavior.py: DllName is argument 3, in R8 (verified live
        // there); R9 is the OUT handle slot.
        assert_eq!(slot("LdrLoadDll", "DllName"), (3, s("r8"), Direction::In));
        assert_eq!(
            slot("LdrLoadDll", "DllHandle"),
            (4, s("r9"), Direction::Out)
        );
        assert_eq!(row("LdrLoadDll").parameters[2].ty, "PUNICODE_STRING");
        // behavior.py `_STK5`/`_STK6` and unpack.rs `read_api_call`: Protect is
        // argument 6 at [rsp+0x30]; unpack.rs reads *BaseAddress through RDX
        // and *RegionSize through R9.
        let alloc = "NtAllocateVirtualMemory";
        assert_eq!(slot(alloc, "ProcessHandle"), (1, s("rcx"), Direction::In));
        assert_eq!(slot(alloc, "BaseAddress"), (2, s("rdx"), Direction::InOut));
        assert_eq!(slot(alloc, "RegionSize"), (4, s("r9"), Direction::InOut));
        let allocation_type = (5, s("[rsp+0x28]"), Direction::In);
        assert_eq!(slot(alloc, "AllocationType"), allocation_type);
        assert_eq!(slot(alloc, "Protect"), (6, s("[rsp+0x30]"), Direction::In));
        // NewProtect is argument 4, a value in R9 (`r9d` in unpack.rs), which
        // also reads *BaseAddress through RDX and the size through R8.
        let protect = "NtProtectVirtualMemory";
        assert_eq!(slot(protect, "NewProtect"), (4, s("r9"), Direction::In));
        assert_eq!(
            slot(protect, "BaseAddress"),
            (2, s("rdx"), Direction::InOut)
        );
        assert_eq!(slot(protect, "RegionSize"), (3, s("r8"), Direction::InOut));
        let old = (5, s("[rsp+0x28]"), Direction::Out);
        assert_eq!(slot(protect, "OldProtect"), old);
        // The third unpack.rs hook: ProcessHandle in R9, StartRoutine at
        // [rsp+0x28], its parameter at [rsp+0x30].
        let thread = "NtCreateThreadEx";
        assert_eq!(slot(thread, "ProcessHandle"), (4, s("r9"), Direction::In));
        let start = (5, s("[rsp+0x28]"), Direction::In);
        assert_eq!(slot(thread, "StartRoutine"), start);
        assert_eq!(
            slot(thread, "Argument"),
            (6, s("[rsp+0x30]"), Direction::In)
        );
    }

    #[test]
    fn bundled_table_covers_the_planned_rows() {
        let table = table();
        assert!(table.len() >= 40, "{} rows", table.len());
        // T08 §4.6's cloak APIs, the three unpack.rs hooks and LdrLoadDll.
        for symbol in [
            "NtQueryInformationProcess",
            "NtSetInformationThread",
            "NtCreateThreadEx",
            "NtQueryObject",
            "NtClose",
            "NtGetContextThread",
            "NtSetContextThread",
            "NtQuerySystemInformation",
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "LdrLoadDll",
        ] {
            let found = table.get(symbol).unwrap_or_else(|| panic!("{symbol}"));
            assert_eq!(
                (found.symbol.as_str(), found.module.as_str()),
                (symbol, "ntdll")
            );
        }
        let header = Source::Header {
            kit: Kit::Wdk,
            path: "km/wdm.h".into(),
            declared: "ZwMapViewOfSection".into(),
        };
        assert_eq!(row("NtMapViewOfSection").source, header);
        assert_eq!(row("NtCreateThreadEx").source, Source::Undocumented);
    }

    #[test]
    fn hooked_and_cloak_target_apis_report_their_verification() {
        use Verification::{HeaderChecked, Unverified};
        // The ntdll rows aletheia/behavior.py and unpack.rs hook, then the
        // ntdll APIs T08 section 4.6's `standard` cloak patches.
        let expected = [
            ("LdrLoadDll", Unverified),
            ("NtAllocateVirtualMemory", HeaderChecked),
            ("NtProtectVirtualMemory", Unverified),
            ("NtCreateThreadEx", Unverified),
            ("NtQueryInformationProcess", HeaderChecked),
            ("NtSetInformationThread", HeaderChecked),
            ("NtQueryObject", HeaderChecked),
            ("NtClose", HeaderChecked),
            ("NtGetContextThread", Unverified),
            ("NtSetContextThread", Unverified),
            ("NtQuerySystemInformation", HeaderChecked),
        ];
        for (symbol, verification) in expected {
            assert_eq!(row(symbol).verification, verification, "{symbol}");
            // The Zw spelling a caller may hook reports the same.
            if let Some(twin) = twin(symbol) {
                assert_eq!(row(&twin).verification, verification, "{twin}");
            }
            let json = serde_json::to_value(row(symbol)).unwrap();
            let name = serde_json::to_value(verification).unwrap();
            assert_eq!(json["verification"], name, "{symbol}");
        }
        assert_eq!(
            serde_json::to_value(row("NtGetContextThread")).unwrap()["verification"],
            "unverified"
        );
        assert_eq!(
            serde_json::to_value(row("NtClose")).unwrap()["verification"],
            "header_checked"
        );

        // Every bundled row's verification follows its source, and exactly
        // the undocumented rows are unverified.
        for found in table().rows() {
            let derived = match found.source {
                Source::Header { .. } => HeaderChecked,
                Source::Doc { .. } => Verification::DocumentCited,
                Source::Undocumented => Unverified,
            };
            assert_eq!(found.verification, derived, "{}", found.symbol);
        }
        let unverified = table()
            .rows()
            .iter()
            .filter(|found| found.verification == Unverified)
            .count();
        let provenance: Value = serde_json::from_str(PROVENANCE).unwrap();
        let recorded = provenance["row_counts"]["undocumented"].as_u64();
        assert_eq!(Some(unverified as u64), recorded);
        assert!(unverified > 0);

        // A parsed table derives it per row; the table cannot claim it.
        let text = format!(
            "{HEADER}\n{ROW_CLOSE}\n\
             ntdll\tNtOpenFile\tNTSTATUS\tin HANDLE Handle\t\
             doc:https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-ntopenfile\n\
             ntdll\tNtYieldExecution\tNTSTATUS\tvoid\tundocumented\n"
        );
        let parsed = parse(text.as_bytes()).unwrap();
        let kinds: Vec<_> = parsed.rows().iter().map(|row| row.verification).collect();
        assert_eq!(
            kinds,
            [HeaderChecked, Verification::DocumentCited, Unverified]
        );
    }

    #[test]
    fn twins_resolve_to_one_row_and_names_are_exact() {
        let nt = row("NtProtectVirtualMemory");
        assert!(std::ptr::eq(row("ZwProtectVirtualMemory"), nt));
        assert!(std::ptr::eq(row("ZwClose"), row("NtClose")));
        for missing in [
            "",
            "Nt",
            "Zw",
            "ntclose",
            "NTCLOSE",
            "ZwLoadDll",
            "LdrLoadDllEx",
            "NtClose ",
            "Zw\u{e9}Close",
            "\u{e9}",
        ] {
            assert!(prototype(missing).is_none(), "{missing:?}");
        }
        // A table holding only the Zw spelling answers for the Nt spelling.
        let text = format!(
            "{HEADER}\nntoskrnl\tZwClose\tNTSTATUS\tin HANDLE Handle\twdk:km/wdm.h#ZwClose\n"
        );
        let table = parse(text.as_bytes()).unwrap();
        assert_eq!(table.get("NtClose").unwrap().symbol, "ZwClose");
    }

    #[test]
    fn win64_entry_slots_follow_the_shadow_space_rule() {
        let names: Vec<_> = (1..=7)
            .map(|position| win64_entry_slot(position).unwrap().to_string())
            .collect();
        let expected = [
            "rcx",
            "rdx",
            "r8",
            "r9",
            "[rsp+0x28]",
            "[rsp+0x30]",
            "[rsp+0x38]",
        ];
        assert_eq!(names, expected);
        // NtCreateThreadEx's 11th and last argument, AttributeList.
        assert_eq!(slot("NtCreateThreadEx", "AttributeList").1, "[rsp+0x58]");
        assert_eq!(
            win64_entry_slot(11),
            Some(EntrySlot::Stack { rsp_offset: 0x58 })
        );
        assert_eq!(win64_entry_slot(0), None);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(win64_entry_slot(usize::MAX), None);
        let register = serde_json::to_value(win64_entry_slot(3).unwrap()).unwrap();
        assert_eq!(register, json!({"kind": "register", "register": "r8"}));
        let stack = serde_json::to_value(win64_entry_slot(6).unwrap()).unwrap();
        assert_eq!(stack, json!({"kind": "stack", "rsp_offset": 0x30}));
    }

    #[test]
    fn directions_say_when_to_read_an_argument() {
        assert!(Direction::In.read_at_entry() && !Direction::In.read_at_return());
        assert!(!Direction::Out.read_at_entry() && Direction::Out.read_at_return());
        assert!(Direction::InOut.read_at_entry() && Direction::InOut.read_at_return());
        assert_eq!(
            row("NtProtectVirtualMemory").declaration(),
            "NTSTATUS NtProtectVirtualMemory(_In_ HANDLE ProcessHandle, \
             _Inout_ PVOID* BaseAddress, _Inout_ PSIZE_T RegionSize, \
             _In_ ULONG NewProtect, _Out_ PULONG OldProtect)"
        );
        // km/ntifs.h and um/winternl.h annotate NtQueryObject this way.
        assert_eq!(
            row("NtQueryObject").declaration(),
            "NTSTATUS NtQueryObject(_In_opt_ HANDLE Handle, \
             _In_ OBJECT_INFORMATION_CLASS ObjectInformationClass, \
             _Out_opt_ PVOID ObjectInformation, _In_ ULONG ObjectInformationLength, \
             _Out_opt_ PULONG ReturnLength)"
        );
        let text = format!("{HEADER}\nntdll\tNtYieldExecution\tNTSTATUS\tvoid\tundocumented\n");
        let table = parse(text.as_bytes()).unwrap();
        let only = &table.rows()[0];
        assert!(only.parameters.is_empty());
        assert_eq!(only.declaration(), "NTSTATUS NtYieldExecution(void)");
        let json = serde_json::to_value(row("NtClose")).unwrap();
        assert_eq!(json["parameters"][0]["direction"], "in");
        assert_eq!(json["source"]["kind"], "header");
        assert_eq!(json["source"]["kit"], "sdk");
    }

    fn line_error(text: &str) -> (usize, LineProblem) {
        match parse(text.as_bytes()) {
            Err(TableError::Line { line, problem }) => (line, problem),
            other => panic!("{text:?}: {other:?}"),
        }
    }

    /// A table whose only row has `params` and `source`.
    fn with(params: &str, source: &str) -> String {
        format!("{HEADER}\nntdll\tNtClose\tNTSTATUS\t{params}\t{source}\n")
    }

    #[test]
    fn malformed_rows_are_rejected_with_their_line() {
        use LineProblem as L;
        use ParameterProblem as P;
        let p = |position, problem| L::Parameter { position, problem };
        let h = HEADER;
        let undocumented = |params: &str| with(params, "undocumented");
        let source = |source: &str| with("in HANDLE Handle", source);
        let long = "N".repeat(MAX_NAME_BYTES + 1);
        let many = (1..=MAX_PARAMETERS + 1)
            .map(|index| format!("in ULONG A{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let cases: Vec<(String, usize, LineProblem)> = vec![
            (
                format!("# c\n{}\n", h.replace("return", "returns")),
                2,
                L::Header,
            ),
            (format!("{ROW_CLOSE}\n"), 1, L::Header),
            (format!("{h}\r\n{ROW_CLOSE}\n"), 1, L::CarriageReturn),
            (format!("{h}\n{ROW_CLOSE}\r\n"), 2, L::CarriageReturn),
            (format!("{h}\n\n{ROW_CLOSE}\n"), 2, L::Empty),
            (format!("{h}\n{ROW_CLOSE}\n\n"), 3, L::Empty),
            (
                format!("{h}\nntdll\tNtClose\tNTSTATUS\tin HANDLE Handle\n"),
                2,
                L::Columns { found: 4 },
            ),
            (
                format!("{h}\n{ROW_CLOSE}\tmore\n"),
                2,
                L::Columns { found: 6 },
            ),
            (
                format!("{h}\n{}\n", ROW_CLOSE.replace("ntdll", "NTDLL")),
                2,
                L::Module("NTDLL".into()),
            ),
            (
                format!("{h}\n{}\n", ROW_CLOSE.replace("ntdll", "ntdll.dll")),
                2,
                L::Module("ntdll.dll".into()),
            ),
            (
                format!("{h}\n{}\n", ROW_CLOSE.replace("ntdll", "")),
                2,
                L::Module(String::new()),
            ),
            (
                format!(
                    "{h}\n{}\n",
                    ROW_CLOSE.replace("\tNtClose\t", "\tNt-Close\t")
                ),
                2,
                L::Symbol("Nt-Close".into()),
            ),
            (
                format!("{h}\n{}\n", ROW_CLOSE.replace("\tNtClose\t", "\t9Close\t")),
                2,
                L::Symbol("9Close".into()),
            ),
            (
                format!(
                    "{h}\n{}\n",
                    ROW_CLOSE.replace("\tNtClose\t", &format!("\t{long}\t"))
                ),
                2,
                L::Symbol(format!("{}…", &long[..MAX_SNIPPET_BYTES])),
            ),
            (
                format!("{h}\n{}\n", ROW_CLOSE.replace("NTSTATUS", "NTSTATUS****")),
                2,
                L::ReturnType("NTSTATUS****".into()),
            ),
            (
                format!("{h}\n{}\n", ROW_CLOSE.replace("NTSTATUS", "*PVOID")),
                2,
                L::ReturnType("*PVOID".into()),
            ),
            (
                undocumented("in HANDLE"),
                2,
                p(1, P::Shape("in HANDLE".into())),
            ),
            (
                undocumented("in HANDLE Handle extra"),
                2,
                p(1, P::Shape("in HANDLE Handle extra".into())),
            ),
            (undocumented(""), 2, p(1, P::Shape(String::new()))),
            (
                undocumented("in HANDLE Handle,"),
                2,
                p(2, P::Shape(String::new())),
            ),
            (
                undocumented("void, in HANDLE Handle"),
                2,
                p(1, P::Shape("void".into())),
            ),
            (
                undocumented("input HANDLE Handle"),
                2,
                p(1, P::Direction("input".into())),
            ),
            (
                undocumented("IN HANDLE Handle"),
                2,
                p(1, P::Direction("IN".into())),
            ),
            (
                undocumented("in ULONG A, opt ULONG B"),
                2,
                p(2, P::Direction("opt".into())),
            ),
            (
                undocumented("in HAN-DLE Handle"),
                2,
                p(1, P::Type("HAN-DLE".into())),
            ),
            (
                undocumented("in PVOID**** P"),
                2,
                p(1, P::Type("PVOID****".into())),
            ),
            (
                undocumented("in HANDLE 1Handle"),
                2,
                p(1, P::Name("1Handle".into())),
            ),
            (
                undocumented("in HANDLE Handle*"),
                2,
                p(1, P::Name("Handle*".into())),
            ),
            (
                undocumented("in HANDLE Handle, in ULONG Handle"),
                2,
                p(2, P::DuplicateName("Handle".into())),
            ),
            (
                undocumented(&many),
                2,
                L::TooManyParameters {
                    limit: MAX_PARAMETERS,
                },
            ),
            (source(""), 2, L::Source(String::new())),
            (source("Undocumented"), 2, L::Source("Undocumented".into())),
            (
                source("phnt:ntpsapi.h#NtClose"),
                2,
                L::Source("phnt:ntpsapi.h#NtClose".into()),
            ),
            (
                source("wdk:km/../ntifs.h#NtClose"),
                2,
                L::Source("wdk:km/../ntifs.h#NtClose".into()),
            ),
            (
                source("wdk:/km/ntifs.h#NtClose"),
                2,
                L::Source("wdk:/km/ntifs.h#NtClose".into()),
            ),
            (
                source("wdk:km\\ntifs.h#NtClose"),
                2,
                L::Source("wdk:km\\ntifs.h#NtClose".into()),
            ),
            (
                source("wdk:C:/km/ntifs.h#NtClose"),
                2,
                L::Source("wdk:C:/km/ntifs.h#NtClose".into()),
            ),
            (
                source("wdk:km/ntifs.txt#NtClose"),
                2,
                L::Source("wdk:km/ntifs.txt#NtClose".into()),
            ),
            (
                source("wdk:km/ntifs.h"),
                2,
                L::Source("wdk:km/ntifs.h".into()),
            ),
            (
                source("sdk:um/winternl.h#"),
                2,
                L::Source("sdk:um/winternl.h#".into()),
            ),
            (
                source("doc:http://learn.microsoft.com/x"),
                2,
                L::Source("doc:http://learn.microsoft.com/x".into()),
            ),
            (
                source("doc:https://example.com/x"),
                2,
                L::Source("doc:https://example.com/x".into()),
            ),
            (
                source("doc:https://learn.microsoft.com/"),
                2,
                L::Source("doc:https://learn.microsoft.com/".into()),
            ),
            (
                source("doc:https://learn.microsoft.com/a b"),
                2,
                L::Source("doc:https://learn.microsoft.com/a b".into()),
            ),
            (
                source(&format!("doc:{LEARN}{}", "x".repeat(MAX_SOURCE_BYTES))),
                2,
                L::Source(format!(
                    "doc:{LEARN}{}…",
                    &"x".repeat(MAX_SNIPPET_BYTES)[32..]
                )),
            ),
            (
                source("sdk:um/winternl.h#NtOpenFile"),
                2,
                L::SourceName {
                    symbol: "NtClose".into(),
                    declared: "NtOpenFile".into(),
                },
            ),
            (
                format!("{h}\n{ROW_CLOSE}\n# between\n{ROW_CLOSE}\n"),
                4,
                L::Duplicate("NtClose".into()),
            ),
            (
                format!(
                    "{h}\n{}\n{ROW_CLOSE}\n",
                    ROW_CLOSE.replace("NtClose", "NtOpenFile")
                ),
                3,
                L::Unsorted {
                    previous: "NtOpenFile".into(),
                    symbol: "NtClose".into(),
                },
            ),
            (
                format!(
                    "{h}\n{ROW_CLOSE}\n{}\n",
                    ROW_CLOSE.replace("NtClose", "ZwClose")
                ),
                3,
                L::Twins {
                    module: "ntdll".into(),
                    symbol: "ZwClose".into(),
                    twin: "NtClose".into(),
                },
            ),
        ];
        for (text, line, problem) in cases {
            assert_eq!(line_error(&text), (line, problem), "{text:?}");
        }
        // The same twins in different modules, and every accepted source
        // kind, parse.
        let text = format!(
            "{h}\n{ROW_CLOSE}\nntoskrnl\tZwClose\tNTSTATUS\tin HANDLE Handle\t\
             doc:https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwclose\n"
        );
        let table = parse(text.as_bytes()).unwrap();
        assert_eq!(table.len(), 2);
        assert!(matches!(table.rows()[1].source, Source::Doc { .. }));
    }

    #[test]
    fn whole_table_limits_are_enforced() {
        assert_eq!(parse(b""), Err(TableError::MissingHeader));
        assert_eq!(parse(b"\n"), Err(TableError::MissingHeader));
        assert_eq!(parse(b"# only a comment\n"), Err(TableError::MissingHeader));
        assert_eq!(
            parse(format!("{HEADER}\n").as_bytes()).map(|t| t.len()),
            Ok(0)
        );
        assert_eq!(parse(HEADER.as_bytes()).map(|t| t.len()), Ok(0));
        let mut bytes = format!("{HEADER}\n# ").into_bytes();
        bytes.push(0xff);
        let offset = HEADER.len() + 3;
        assert_eq!(parse(&bytes), Err(TableError::NotUtf8 { offset }));

        let mut exact = format!("{HEADER}\n#");
        exact.push_str(&"x".repeat(MAX_TABLE_BYTES - exact.len() - 1));
        exact.push('\n');
        assert_eq!(exact.len(), MAX_TABLE_BYTES);
        assert_eq!(parse(exact.as_bytes()).map(|t| t.len()), Ok(0));
        exact.push('#');
        let size = MAX_TABLE_BYTES + 1;
        let too_large = TableError::TooLarge {
            size,
            limit: MAX_TABLE_BYTES,
        };
        assert_eq!(parse(exact.as_bytes()), Err(too_large));

        let rows = |count: usize| {
            let mut text = format!("{HEADER}\n");
            for index in 0..count {
                text.push_str(&format!(
                    "ntdll\tNt{index:05}\tNTSTATUS\tvoid\tundocumented\n"
                ));
            }
            text
        };
        assert_eq!(
            parse(rows(MAX_ROWS).as_bytes()).map(|t| t.len()),
            Ok(MAX_ROWS)
        );
        let too_many = TableError::TooManyRows { limit: MAX_ROWS };
        assert_eq!(parse(rows(MAX_ROWS + 1).as_bytes()), Err(too_many));
    }

    #[test]
    fn mutated_tables_never_panic() {
        let mut accepted = 0;
        let mutations = crate::test_mutations::byte_mutations(BUNDLED, 4096, 0x5eed_7a61_0000_0001);
        for bytes in mutations {
            if let Ok(parsed) = parse(&bytes) {
                accepted += 1;
                let sorted = parsed
                    .rows()
                    .windows(2)
                    .all(|pair| pair[0].symbol < pair[1].symbol);
                assert!(sorted);
            }
        }
        // Edits inside comments still parse; most row edits do not.
        assert!(accepted > 0 && accepted < 4096, "{accepted} accepted");
    }

    #[test]
    fn provenance_describes_every_row() {
        let provenance: Value = serde_json::from_str(PROVENANCE).unwrap();
        let files = provenance["windows_kits"]["files"].as_array().unwrap();
        for file in files {
            let sha256 = file["sha256"].as_str().unwrap();
            assert_eq!(sha256.len(), 64);
            assert!(
                sha256
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert!(file["bytes"].as_u64().is_some_and(|bytes| bytes > 0));
        }
        let mut counts = BTreeMap::<&str, u64>::new();
        let mut undocumented = Vec::new();
        for row in table().rows() {
            match &row.source {
                Source::Header { kit, path, .. } => {
                    *counts.entry("header").or_default() += 1;
                    let kit = serde_json::to_value(kit).unwrap();
                    let listed = files
                        .iter()
                        .any(|file| file["path"] == path.as_str() && file["kit"] == kit);
                    assert!(listed, "{} cites unlisted {kit} {path}", row.symbol);
                }
                Source::Doc { .. } => *counts.entry("doc").or_default() += 1,
                Source::Undocumented => {
                    *counts.entry("undocumented").or_default() += 1;
                    undocumented.push(row.symbol.as_str());
                }
            }
        }
        for kind in ["header", "doc", "undocumented"] {
            let recorded = provenance["row_counts"][kind].as_u64();
            assert_eq!(
                recorded,
                Some(counts.get(kind).copied().unwrap_or(0)),
                "{kind}"
            );
        }
        assert_eq!(provenance["undocumented_rows"], json!(undocumented));
        // Provenance states what callers see for those rows.
        let verification = &provenance["verification"];
        assert_eq!(verification["field"], "verification");
        assert_eq!(
            verification["values"],
            json!({
                "wdk": "header_checked",
                "sdk": "header_checked",
                "doc": "document_cited",
                "undocumented": "unverified",
            })
        );
        for (kind, value) in verification["values"].as_object().unwrap() {
            let parsed: Verification = serde_json::from_value(value.clone()).unwrap();
            let rows = table().rows().iter().filter(|row| match &row.source {
                Source::Header { kit, .. } => serde_json::to_value(kit).unwrap() == kind.as_str(),
                Source::Doc { .. } => kind == "doc",
                Source::Undocumented => kind == "undocumented",
            });
            for found in rows {
                assert_eq!(found.verification, parsed, "{}", found.symbol);
            }
        }
        let deviations = provenance["deviations"].as_array().unwrap();
        for deviation in deviations {
            let found = row(deviation["symbol"].as_str().unwrap());
            assert!(matches!(found.source, Source::Header { .. }));
            let name = deviation["parameter"].as_str().unwrap();
            let (_, parameter) = found.parameter(name).unwrap();
            assert_eq!(deviation["table"], json!(direction_token(parameter)));
            assert_ne!(deviation["header"], deviation["table"]);
        }
        for live in provenance["live_slots"].as_array().unwrap() {
            let found = row(live["symbol"].as_str().unwrap());
            let (position, _) = found
                .parameter(live["parameter"].as_str().unwrap())
                .unwrap();
            assert_eq!(live["position"].as_u64(), Some(position as u64));
            let slot = win64_entry_slot(position).unwrap().to_string();
            assert_eq!(live["slot"], json!(slot));
        }
    }

    /// One parameter of a header declaration, directions in table spelling.
    #[derive(Debug)]
    struct HeaderParameter {
        name: String,
        ty: String,
        direction: String,
    }

    /// Checks every `wdk:` and `sdk:` row against the Windows Kits headers that
    /// provenance.json records: each file's size and SHA-256, then the cited
    /// declaration's parameter count, order, names, types and SAL or IN/OUT
    /// directions. Run it after appending such a row:
    /// `cargo test -p aletheia-core native_api -- --ignored`. Set
    /// `ALETHEIA_WINDOWS_KITS_INCLUDE` to use another copy of the same files.
    #[test]
    #[ignore = "reads the Windows Kits headers installed on this machine"]
    fn header_rows_match_the_installed_windows_kit() {
        let provenance: Value = serde_json::from_str(PROVENANCE).unwrap();
        let kits = &provenance["windows_kits"];
        let root = std::env::var_os("ALETHEIA_WINDOWS_KITS_INCLUDE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(kits["include_root"].as_str().unwrap()));
        if !root.is_dir() {
            eprintln!(
                "skipped: no Windows Kits include root at {}",
                root.display()
            );
            return;
        }
        let mut headers = BTreeMap::new();
        for file in kits["files"].as_array().unwrap() {
            let path = file["path"].as_str().unwrap();
            let bytes = std::fs::read(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert!(bytes.len() <= 4 << 20, "{path} is over 4 MiB");
            assert_eq!(
                Some(bytes.len() as u64),
                file["bytes"].as_u64(),
                "{path} size"
            );
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let recorded = file["sha256"].as_str().unwrap();
            assert_eq!(digest, recorded, "{path} changed: re-check its rows");
            let text = strip_comments(&String::from_utf8_lossy(&bytes));
            headers.insert(path.to_owned(), text);
        }
        let deviations = provenance["deviations"].as_array().unwrap();
        let (mut checked, mut excused, mut failures) = (0, 0, Vec::new());
        for row in table().rows() {
            let Source::Header { path, declared, .. } = &row.source else {
                continue;
            };
            checked += 1;
            let text = &headers[path.as_str()];
            let Some(theirs) = header_parameters(text, declared) else {
                failures.push(format!("{}: no NTAPI {declared} in {path}", row.symbol));
                continue;
            };
            if theirs.len() != row.parameters.len() {
                let (header, table) = (theirs.len(), row.parameters.len());
                failures.push(format!(
                    "{}: {header} parameters, table {table}",
                    row.symbol
                ));
                continue;
            }
            for (position, (header, ours)) in (1..).zip(theirs.iter().zip(&row.parameters)) {
                let symbol = &row.symbol;
                if header.name != ours.name || header.ty != ours.ty {
                    failures.push(format!(
                        "{symbol} parameter {position}: header {} {}, table {} {}",
                        header.ty, header.name, ours.ty, ours.name
                    ));
                }
                let token = direction_token(ours);
                if header.direction == token {
                    continue;
                }
                let recorded = deviations.iter().any(|deviation| {
                    deviation["symbol"] == symbol.as_str()
                        && deviation["parameter"] == ours.name.as_str()
                        && deviation["header"] == header.direction.as_str()
                        && deviation["table"] == token.as_str()
                });
                if recorded {
                    excused += 1;
                } else {
                    failures.push(format!(
                        "{symbol} {}: header {}, table {token}",
                        ours.name, header.direction
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert_eq!(
            excused,
            deviations.len(),
            "a recorded deviation no longer applies"
        );
        assert_eq!(Some(checked), provenance["row_counts"]["header"].as_u64());
        eprintln!("checked {checked} header rows against {}", root.display());
    }

    /// `text` with `//` and `/* */` comments blanked (string literals are not
    /// special-cased; no declaration the table cites contains one).
    fn strip_comments(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('/') {
            out.push_str(&rest[..at]);
            let tail = &rest[at..];
            if tail.starts_with("//") {
                rest = tail.find('\n').map_or("", |end| &tail[end..]);
            } else if let Some(body) = tail.strip_prefix("/*") {
                out.push(' ');
                rest = body.find("*/").map_or("", |end| &body[end + 2..]);
            } else {
                out.push('/');
                rest = &tail[1..];
            }
        }
        out.push_str(rest);
        out
    }

    /// Text up to the `)` that closes an already opened `(`.
    fn balanced(text: &str) -> Option<&str> {
        let mut depth = 1usize;
        for (at, byte) in text.bytes().enumerate().take(16 << 10) {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&text[..at]);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn is_word_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    /// Parameters of the first `NTAPI name(…)` declaration in `text`.
    fn header_parameters(text: &str, name: &str) -> Option<Vec<HeaderParameter>> {
        for (at, _) in text.match_indices(name) {
            let before = &text[..at];
            let after = text[at + name.len()..].trim_start();
            let starts_word = before.bytes().next_back().is_none_or(|b| !is_word_byte(b));
            let callee = before.trim_end();
            let ntapi = callee
                .strip_suffix("NTAPI")
                .is_some_and(|head| head.bytes().next_back().is_none_or(|b| !is_word_byte(b)));
            let Some(list) = after.strip_prefix('(') else {
                continue;
            };
            if !starts_word || !ntapi {
                continue;
            }
            let inner = balanced(list)?;
            if matches!(inner.trim(), "" | "VOID" | "void") {
                return Some(Vec::new());
            }
            let mut parameters = Vec::new();
            let (mut depth, mut start) = (0usize, 0);
            for (index, byte) in inner.bytes().enumerate() {
                match byte {
                    b'(' => depth += 1,
                    b')' => depth = depth.saturating_sub(1),
                    b',' if depth == 0 => {
                        parameters.push(header_parameter(&inner[start..index])?);
                        start = index + 1;
                    }
                    _ => {}
                }
            }
            parameters.push(header_parameter(&inner[start..])?);
            return Some(parameters);
        }
        None
    }

    fn sal_direction(word: &str) -> Option<&'static str> {
        if word.starts_with("_Inout") {
            Some("inout")
        } else if word.starts_with("_Out") {
            Some("out")
        } else if word.starts_with("_In") || word == "_Reserved_" {
            Some("in")
        } else {
            None
        }
    }

    /// One declared parameter: SAL annotations (with their argument lists) and
    /// legacy `IN`/`OUT`/`OPTIONAL` give the direction, the last identifier is
    /// the name and the rest is the type.
    fn header_parameter(text: &str) -> Option<HeaderParameter> {
        let bytes = text.as_bytes();
        let mut words: Vec<&str> = Vec::new();
        let (mut sal, mut optional, mut legacy_in, mut legacy_out) = (None, false, false, false);
        let mut at = 0;
        while at < bytes.len() {
            let byte = bytes[at];
            if byte.is_ascii_whitespace() {
                at += 1;
                continue;
            }
            if byte == b'*' {
                words.push("*");
                at += 1;
                continue;
            }
            if !is_word_byte(byte) {
                return None;
            }
            let start = at;
            while at < bytes.len() && is_word_byte(bytes[at]) {
                at += 1;
            }
            let word = &text[start..at];
            if word.starts_with('_') {
                let rest = text[at..].trim_start();
                if let Some(arguments) = rest.strip_prefix('(') {
                    let open = text.len() - arguments.len();
                    at = open + balanced(arguments)?.len() + 1;
                }
                if sal.is_none() {
                    sal = sal_direction(word);
                    optional |= sal.is_some() && word.contains("_opt_");
                }
                continue;
            }
            match word {
                "IN" => legacy_in = true,
                "OUT" => legacy_out = true,
                "OPTIONAL" => optional = true,
                _ => words.push(word),
            }
        }
        let legacy = match (legacy_in, legacy_out) {
            (true, true) => Some("inout"),
            (true, false) => Some("in"),
            (false, true) => Some("out"),
            (false, false) => None,
        };
        let direction = sal.or(legacy)?;
        let name = words.pop()?.to_owned();
        let mut ty = String::new();
        for word in words {
            if word != "*" && !ty.is_empty() {
                ty.push(' ');
            }
            ty.push_str(word);
        }
        let direction = if optional {
            format!("{direction}_opt")
        } else {
            direction.to_owned()
        };
        Some(HeaderParameter {
            name,
            ty,
            direction,
        })
    }
}
