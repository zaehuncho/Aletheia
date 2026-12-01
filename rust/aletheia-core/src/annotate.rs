//! Generated annotations (suite plan T18 §4.8, master plan C36): names for
//! status codes, Win32 errors, window messages and IOCTL codes on operands
//! whose type is proven, each with the basis that allows it.
//!
//! An [`Annotation`] has an [`Anchor`] (an instruction operand, a call
//! argument, or a call), a [`Kind`], text, every name its value has, a
//! [`Basis`], evidence [`Source`]s, and one C4 [`Claim`]. [`annotate_value`]
//! builds one from a value and its basis and refuses a basis that does not
//! type the value ([`Refusal`]); an [`Basis::Untyped`] annotation is off by
//! default ([`Options::untyped`]) and always heuristic.
//!
//! The value decoders live in submodules: [`codes`] (`HRESULT` and `NTSTATUS`
//! fields, `HRESULT_FROM_WIN32`, `HRESULT_FROM_NT`, `NTSTATUS_FROM_WIN32`,
//! Win32 error names through `win32_api::associated_enum` on `WIN32_ERROR`),
//! [`ioctl`] (the one `CTL_CODE` decoder, which T20 consumes, D44) and
//! [`messages`] (window-message ranges). Which untyped parameters carry a
//! value family is `data/annotate/param_families.tsv`, read by [`families`];
//! `data/annotate/provenance.json` records where every table came from.
//!
//! [`Provider`] answers T04's `Context::annotation(va, operand)`. `Argument`
//! and `Call` anchors render as the call's operand-0 annotation until T04
//! adds the defaulted `Context` method for them (§4.8).
//!
//! Not here yet: names of `HRESULT`, `NTSTATUS`, `WM_*` and `IOCTL_*`
//! constants (T18-M11 generates `constants.tsv` from Win32 metadata),
//! `annotate::run` over a program (M11), NT field names (M12) and API
//! summaries. Nothing here executes or modifies the sample.

pub mod codes;
pub mod ioctl;
pub mod messages;

use crate::ir::Source;
use crate::strings::model::ClaimLabel;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::sync::OnceLock;

const BUNDLED_FAMILIES: &[u8] = include_bytes!("../data/annotate/param_families.tsv");

/// The column header row of `param_families.tsv` format 1.
pub const FAMILIES_HEADER: &str = "module\tfunction\tposition\tparameter\tfamily\tsource";
/// Largest families table [`parse_families`] accepts, in bytes.
pub const MAX_FAMILIES_BYTES: usize = 64 * 1024;
/// Most rows [`parse_families`] accepts.
pub const MAX_FAMILY_ROWS: usize = 1024;
/// Highest parameter position a row may name (`native_api::MAX_PARAMETERS`).
pub const MAX_POSITION: u16 = 32;
/// Longest module, function or parameter name, in bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// Longest `source` column, in bytes.
pub const MAX_SOURCE_BYTES: usize = 256;
/// Most annotations one [`Provider`] holds; more are counted in
/// [`Provider::omitted_by_limit`].
pub const MAX_ANNOTATIONS: usize = 262_144;
/// Most evidence sources kept on one annotation.
pub const MAX_EVIDENCE: usize = 16;
/// Offending text kept in a [`TableError`], in bytes.
const MAX_SNIPPET_BYTES: usize = 64;

/// What an annotation is attached to. RVAs are image-relative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Anchor {
    /// Operand `operand` (zero-based) of the instruction at `instruction_rva`.
    Operand { instruction_rva: u32, operand: u8 },
    /// The one-based argument `position` of the call at `call_rva`.
    Argument { call_rva: u32, position: u16 },
    /// The call at `call_rva` itself (an API summary).
    Call { call_rva: u32 },
}

impl Anchor {
    /// The instruction the anchor belongs to.
    pub const fn rva(&self) -> u32 {
        match *self {
            Self::Operand {
                instruction_rva, ..
            } => instruction_rva,
            Self::Argument { call_rva, .. } | Self::Call { call_rva } => call_rva,
        }
    }
}

/// The value family a constant belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Ntstatus,
    Hresult,
    Win32Error,
    WindowMessage,
    /// A `CTL_CODE`-encoded control code (IOCTL or FSCTL).
    Ioctl,
}

impl Family {
    /// The family a prototype type proves: `NTSTATUS`, `HRESULT` and
    /// `WIN32_ERROR` (metadata and header spellings agree on these names).
    /// Other types prove nothing; a `param_families.tsv` row can still give
    /// such a parameter a family.
    pub fn from_type(ty: &str) -> Option<Self> {
        match ty {
            "NTSTATUS" => Some(Self::Ntstatus),
            "HRESULT" => Some(Self::Hresult),
            "WIN32_ERROR" => Some(Self::Win32Error),
            _ => None,
        }
    }

    /// The `family` column spelling, such as `window_message`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ntstatus => "ntstatus",
            Self::Hresult => "hresult",
            Self::Win32Error => "win32_error",
            Self::WindowMessage => "window_message",
            Self::Ioctl => "ioctl",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::Ntstatus,
            Self::Hresult,
            Self::Win32Error,
            Self::WindowMessage,
            Self::Ioctl,
        ]
        .into_iter()
        .find(|family| family.as_str() == text)
    }

    /// The annotation kind a value of this family produces.
    pub const fn kind(self) -> Kind {
        match self {
            Self::Ntstatus | Self::Hresult | Self::Win32Error => Kind::StatusCode,
            Self::WindowMessage => Kind::WindowMessage,
            Self::Ioctl => Kind::Ioctl,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an annotation says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An `NTSTATUS`, `HRESULT` or Win32 error.
    StatusCode,
    WindowMessage,
    Ioctl,
    /// A PEB, TEB or `KUSER_SHARED_DATA` field (T18-M12).
    NtField,
    /// A one-line API summary.
    ApiSummary,
}

/// A segment register used as a base (§4.8 NT fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Segment {
    Fs,
    Gs,
}

/// Why an annotation may be shown (§4.8). Every basis but
/// [`Basis::Untyped`] comes from a type or a table row that the caller
/// proved applies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Basis {
    /// The prototype types the parameter (or result) as `ty`, one of
    /// `NTSTATUS`, `HRESULT` or `WIN32_ERROR`.
    ParameterType {
        function: String,
        position: u16,
        ty: String,
    },
    /// A `param_families.tsv` row gives the parameter its family.
    ParameterFamily {
        module: String,
        function: String,
        position: u16,
    },
    /// An immediate compared or tested against the result of `function`,
    /// whose return type is `result_type` (by `flow::Ssa` def-use).
    ResultCompare {
        function: String,
        result_type: String,
    },
    /// A `gs:`/`fs:` displacement read (NT fields).
    SegmentBase { segment: Segment, displacement: u32 },
    /// A read at a constant address such as `KUSER_SHARED_DATA`.
    FixedAddress { address: u64 },
    /// A T02-M5 role tag.
    RoleTag { tag: String },
    /// No typing basis: off by default and heuristic.
    Untyped,
}

impl Basis {
    /// One line naming the basis, used as the claim's method.
    pub fn summary(&self) -> String {
        match self {
            Self::ParameterType {
                function,
                position,
                ty,
            } => format!("parameter {position} of {function} is typed {ty}"),
            Self::ParameterFamily {
                module,
                function,
                position,
            } => format!("param_families.tsv row {module}!{function} parameter {position}"),
            Self::ResultCompare {
                function,
                result_type,
            } => format!("compared with the {result_type} result of {function}"),
            Self::SegmentBase {
                segment,
                displacement,
            } => {
                let segment = match segment {
                    Segment::Fs => "fs",
                    Segment::Gs => "gs",
                };
                format!("{segment}:[{displacement:#x}] read")
            }
            Self::FixedAddress { address } => format!("read at fixed address {address:#x}"),
            Self::RoleTag { tag } => format!("role tag {tag}"),
            Self::Untyped => "no typing basis".into(),
        }
    }
}

/// The one C4 claim of an annotation: a label from the shared set and the
/// method or reason behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub label: ClaimLabel,
    pub method: String,
}

/// One generated annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotation {
    pub anchor: Anchor,
    pub kind: Kind,
    pub family: Family,
    /// The 32-bit value named.
    pub value: u32,
    /// What a view shows, such as `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)`.
    pub text: String,
    /// Every name the value has, in table order; empty when it has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    pub basis: Basis,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Source>,
    pub claim: Claim,
}

/// Annotation switches. The default shows typed annotations only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    /// Name constants with [`Basis::Untyped`] (heuristic; off by default, B21).
    #[serde(default)]
    pub untyped: bool,
}

/// Why [`annotate_value`] made no annotation. Each refusal is counted as
/// "refused for missing basis" in T18's coverage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Refusal {
    #[error("untyped annotations are off")]
    UntypedDisabled,
    #[error("{value:#x} is not a 32-bit value or its sign extension")]
    ValueTooWide { value: u64 },
    #[error("basis types {found:?}, not {expected}")]
    FamilyMismatch {
        expected: Family,
        found: Option<Family>,
    },
    #[error("no param_families.tsv row for {module}!{function} parameter {position}")]
    NoFamilyRow {
        module: String,
        function: String,
        position: u16,
    },
    #[error("the basis does not apply to a {family} value")]
    BasisNotApplicable { family: Family },
    #[error("parameter position 0 is not one-based")]
    ZeroPosition,
}

/// Builds the annotation of `value`, a constant of `family` at `anchor`,
/// after checking that `basis` types it. `machine` (`IMAGE_FILE_HEADER.Machine`)
/// selects the Win32 metadata architecture; on another machine Win32 error
/// names are not looked up. At most [`MAX_EVIDENCE`] sources are kept.
///
/// `value` may be the 64-bit sign extension of a 32-bit immediate (as
/// `cmp rax, imm32` encodes `0xC0000022`); anything wider is refused.
pub fn annotate_value(
    machine: u16,
    anchor: Anchor,
    family: Family,
    value: u64,
    basis: Basis,
    mut evidence: Vec<Source>,
    options: &Options,
) -> Result<Annotation, Refusal> {
    let value = narrow(value).ok_or(Refusal::ValueTooWide { value })?;
    let label = check_basis(family, &basis, options)?;
    let (text, names) = describe(machine, family, value);
    evidence.truncate(MAX_EVIDENCE);
    let method = basis.summary();
    Ok(Annotation {
        anchor,
        kind: family.kind(),
        family,
        value,
        text,
        names,
        basis,
        evidence,
        claim: Claim { label, method },
    })
}

/// The text and every name of `value` read as `family`, without a basis.
pub fn describe(machine: u16, family: Family, value: u32) -> (String, Vec<String>) {
    match family {
        Family::Ntstatus | Family::Hresult | Family::Win32Error => {
            let description = codes::describe(machine, family, value);
            (description.text, description.names)
        }
        Family::WindowMessage => (messages::classify(value).text(), Vec::new()),
        Family::Ioctl => (ioctl::decode(value).ctl_code(), Vec::new()),
    }
}

fn narrow(value: u64) -> Option<u32> {
    let low = value as u32;
    let extended = i64::from(low as i32) as u64;
    (value <= u64::from(u32::MAX) || value == extended).then_some(low)
}

fn check_basis(family: Family, basis: &Basis, options: &Options) -> Result<ClaimLabel, Refusal> {
    let mismatch = |found: Option<Family>| {
        if found == Some(family) {
            Ok(ClaimLabel::Proved)
        } else {
            Err(Refusal::FamilyMismatch {
                expected: family,
                found,
            })
        }
    };
    match basis {
        Basis::ParameterType { position, ty, .. } => {
            if *position == 0 {
                return Err(Refusal::ZeroPosition);
            }
            mismatch(Family::from_type(ty))
        }
        Basis::ResultCompare { result_type, .. } => mismatch(Family::from_type(result_type)),
        Basis::ParameterFamily {
            module,
            function,
            position,
        } => {
            if *position == 0 {
                return Err(Refusal::ZeroPosition);
            }
            let row = families()
                .ok()
                .and_then(|table| table.get(module, function, *position))
                .ok_or_else(|| Refusal::NoFamilyRow {
                    module: module.clone(),
                    function: function.clone(),
                    position: *position,
                })?;
            mismatch(Some(row.family))
        }
        Basis::SegmentBase { .. } | Basis::FixedAddress { .. } => {
            Err(Refusal::BasisNotApplicable { family })
        }
        // A T02-M5 tag is a naming grade, not a proof of the value's type.
        Basis::RoleTag { .. } => Ok(ClaimLabel::Heuristic),
        Basis::Untyped if options.untyped => Ok(ClaimLabel::Heuristic),
        Basis::Untyped => Err(Refusal::UntypedDisabled),
    }
}

/// Annotations by anchor for T04's `Context::annotation(va, operand)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Provider {
    image_base: u64,
    annotations: Vec<Annotation>,
    omitted_by_limit: usize,
}

impl Provider {
    /// Holds `annotations` for an image loaded at `image_base`, keeping the
    /// first [`MAX_ANNOTATIONS`] and counting the rest. Order is by anchor,
    /// then text, so lookups do not depend on input order.
    pub fn new(image_base: u64, mut annotations: Vec<Annotation>) -> Self {
        let omitted_by_limit = annotations.len().saturating_sub(MAX_ANNOTATIONS);
        annotations.truncate(MAX_ANNOTATIONS);
        annotations.sort_by(|a, b| {
            a.anchor
                .rva()
                .cmp(&b.anchor.rva())
                .then_with(|| a.anchor.cmp(&b.anchor))
                .then_with(|| a.text.cmp(&b.text))
                .then_with(|| a.value.cmp(&b.value))
        });
        Self {
            image_base,
            annotations,
            omitted_by_limit,
        }
    }

    /// The annotation of operand `operand` of the instruction at `va`. With
    /// no `Operand` anchor there, operand 0 falls back to the lowest-position
    /// `Argument` anchor and then the `Call` anchor of a call at `va` (§4.8).
    pub fn annotation(&self, va: u64, operand: u8) -> Option<&Annotation> {
        let rva = u32::try_from(va.checked_sub(self.image_base)?).ok()?;
        let start = self
            .annotations
            .partition_point(|annotation| annotation.anchor.rva() < rva);
        let at = self.annotations[start..]
            .iter()
            .take_while(|annotation| annotation.anchor.rva() == rva);
        let mut fallback = None;
        for annotation in at {
            match annotation.anchor {
                Anchor::Operand { operand: o, .. } if o == operand => return Some(annotation),
                Anchor::Argument { .. } | Anchor::Call { .. }
                    if operand == 0 && fallback.is_none() =>
                {
                    fallback = Some(annotation);
                }
                _ => {}
            }
        }
        fallback
    }

    /// Every annotation held, in lookup order.
    pub fn annotations(&self) -> &[Annotation] {
        &self.annotations
    }

    /// Annotations dropped by [`MAX_ANNOTATIONS`].
    pub fn omitted_by_limit(&self) -> usize {
        self.omitted_by_limit
    }
}

/// Where a family row's prototype is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FamilySource {
    /// The bundled Win32 metadata prototype (`win32_api::prototype`).
    Win32Metadata,
    /// A Windows Kits declaration: `kit` is `sdk` or `wdk`, `path` is under
    /// the include root, `name` the declared function.
    Header {
        kit: String,
        path: String,
        name: String,
    },
}

/// One `param_families.tsv` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyRow {
    /// Lowercase module name without extension.
    pub module: String,
    pub function: String,
    /// One-based parameter position.
    pub position: u16,
    pub parameter: String,
    pub family: Family,
    pub source: FamilySource,
}

/// A parsed families table, rows sorted by (module, function, position).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FamilyTable {
    rows: Vec<FamilyRow>,
}

impl FamilyTable {
    /// The row for parameter `position` of `function` in `module`. The
    /// module is matched case-insensitively with or without `.dll`; the
    /// function name is case-sensitive, as export names are.
    pub fn get(&self, module: &str, function: &str, position: u16) -> Option<&FamilyRow> {
        let module = module.to_ascii_lowercase();
        let module = module.strip_suffix(".dll").unwrap_or(&module);
        self.rows
            .binary_search_by(|row| {
                (row.module.as_str(), row.function.as_str(), row.position)
                    .cmp(&(module, function, position))
            })
            .ok()
            .map(|index| &self.rows[index])
    }

    /// Every row, in table order.
    pub fn rows(&self) -> &[FamilyRow] {
        &self.rows
    }
}

/// The bundled `data/annotate/param_families.tsv`, parsed on first use.
pub fn families() -> Result<&'static FamilyTable, &'static TableError> {
    static TABLE: OnceLock<Result<FamilyTable, TableError>> = OnceLock::new();
    TABLE
        .get_or_init(|| parse_families(BUNDLED_FAMILIES))
        .as_ref()
}

/// A rejected data table, naming the one-based line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TableError {
    #[error("table is {bytes} bytes, more than {limit}")]
    TooLarge { bytes: usize, limit: usize },
    #[error("table has more than {limit} rows")]
    TooManyRows { limit: usize },
    #[error("table is not UTF-8")]
    NotUtf8,
    #[error("table does not end with a line feed")]
    MissingFinalNewline,
    #[error("line {line}: carriage return")]
    CarriageReturn { line: usize },
    #[error("line {line}: expected header {expected:?}, found {found:?}")]
    Header {
        line: usize,
        expected: &'static str,
        found: String,
    },
    #[error("missing header row")]
    MissingHeader,
    #[error("line {line}: {problem} in {text:?}")]
    Row {
        line: usize,
        problem: RowProblem,
        text: String,
    },
}

/// What is wrong with one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RowProblem {
    #[error("wrong column count")]
    Columns,
    #[error("bad module name")]
    Module,
    #[error("bad function name")]
    Function,
    #[error("bad position")]
    Position,
    #[error("bad parameter name")]
    Parameter,
    #[error("unknown family")]
    Family,
    #[error("bad source")]
    Source,
    #[error("bad value")]
    Value,
    #[error("bad name")]
    Name,
    #[error("rows out of order or duplicated")]
    Order,
}

/// The data lines of an LF-terminated, bounded table after its header, as
/// (one-based line, text). Comment lines start with `#`.
pub(crate) fn table_lines<'a>(
    bytes: &'a [u8],
    header: &'static str,
    max_bytes: usize,
    max_rows: usize,
) -> Result<Vec<(usize, &'a str)>, TableError> {
    if bytes.len() > max_bytes {
        return Err(TableError::TooLarge {
            bytes: bytes.len(),
            limit: max_bytes,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| TableError::NotUtf8)?;
    if text.is_empty() {
        return Err(TableError::MissingHeader);
    }
    let body = text
        .strip_suffix('\n')
        .ok_or(TableError::MissingFinalNewline)?;
    let mut seen_header = false;
    let mut rows = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        let number = index + 1;
        if line.contains('\r') {
            return Err(TableError::CarriageReturn { line: number });
        }
        if line.starts_with('#') {
            continue;
        }
        if !seen_header {
            if line != header {
                return Err(TableError::Header {
                    line: number,
                    expected: header,
                    found: snippet(line),
                });
            }
            seen_header = true;
            continue;
        }
        if rows.len() == max_rows {
            return Err(TableError::TooManyRows { limit: max_rows });
        }
        rows.push((number, line));
    }
    if !seen_header {
        return Err(TableError::MissingHeader);
    }
    Ok(rows)
}

pub(crate) fn row_error(line: usize, problem: RowProblem, text: &str) -> TableError {
    TableError::Row {
        line,
        problem,
        text: snippet(text),
    }
}

fn snippet(text: &str) -> String {
    let mut end = text.len().min(MAX_SNIPPET_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

pub(crate) fn is_identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn parse_source(text: &str) -> Option<FamilySource> {
    if text == "win32metadata" {
        return Some(FamilySource::Win32Metadata);
    }
    if text.len() > MAX_SOURCE_BYTES {
        return None;
    }
    let (kit, rest) = text.split_once(':')?;
    if kit != "sdk" && kit != "wdk" {
        return None;
    }
    let (path, name) = rest.split_once('#')?;
    let path_ok = !path.is_empty()
        && !path.starts_with('/')
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != ".."
                && part != "."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        });
    (path_ok && is_identifier(name)).then(|| FamilySource::Header {
        kit: kit.to_owned(),
        path: path.to_owned(),
        name: name.to_owned(),
    })
}

/// Parses a `param_families.tsv` table: [`FAMILIES_HEADER`], then rows of
/// six tab-separated columns strictly ascending by (module, function,
/// position). Never panics; allocation is bounded by [`MAX_FAMILIES_BYTES`]
/// and [`MAX_FAMILY_ROWS`].
pub fn parse_families(bytes: &[u8]) -> Result<FamilyTable, TableError> {
    let lines = table_lines(bytes, FAMILIES_HEADER, MAX_FAMILIES_BYTES, MAX_FAMILY_ROWS)?;
    let mut rows: Vec<FamilyRow> = Vec::with_capacity(lines.len());
    for (line, text) in lines {
        let fail = |problem| row_error(line, problem, text);
        let columns: Vec<&str> = text.splitn(7, '\t').collect();
        let [module, function, position, parameter, family, source] = columns[..] else {
            return Err(fail(RowProblem::Columns));
        };
        if !is_identifier(module) || module.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(fail(RowProblem::Module));
        }
        if !is_identifier(function) {
            return Err(fail(RowProblem::Function));
        }
        let position = position
            .parse::<u16>()
            .ok()
            .filter(|p| (1..=MAX_POSITION).contains(p) && !position.starts_with(['0', '+']))
            .ok_or_else(|| fail(RowProblem::Position))?;
        if !is_identifier(parameter) {
            return Err(fail(RowProblem::Parameter));
        }
        let family = Family::parse(family).ok_or_else(|| fail(RowProblem::Family))?;
        let source = parse_source(source).ok_or_else(|| fail(RowProblem::Source))?;
        let row = FamilyRow {
            module: module.to_owned(),
            function: function.to_owned(),
            position,
            parameter: parameter.to_owned(),
            family,
            source,
        };
        if let Some(previous) = rows.last()
            && (
                previous.module.as_str(),
                previous.function.as_str(),
                previous.position,
            )
                .cmp(&(row.module.as_str(), row.function.as_str(), row.position))
                != Ordering::Less
        {
            return Err(fail(RowProblem::Order));
        }
        rows.push(row);
    }
    Ok(FamilyTable { rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const AMD64: u16 = 0x8664;
    const I386: u16 = 0x14c;

    /// The Windows Kits include root for the ignored header checks, from
    /// `ALETHEIA_WINDOWS_KITS_INCLUDE` or `provenance.json`; `None` (with a
    /// message) when it is not installed.
    pub(crate) fn kits_root() -> Option<PathBuf> {
        let provenance: serde_json::Value =
            serde_json::from_str(include_str!("../data/annotate/provenance.json")).unwrap();
        let root = std::env::var_os("ALETHEIA_WINDOWS_KITS_INCLUDE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(provenance["windows_kits"]["include_root"].as_str().unwrap())
            });
        if root.is_dir() {
            Some(root)
        } else {
            eprintln!(
                "skipped: no Windows Kits include root at {}",
                root.display()
            );
            None
        }
    }

    /// Every `#define NAME <number>` at the start of a line of `path`,
    /// accepting `( 0x0001 )`, an `L` suffix and a trailing `//` comment.
    pub(crate) fn defines(path: &Path) -> Vec<(String, u64)> {
        let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let text = String::from_utf8_lossy(&bytes);
        let mut out = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("#define") else {
                continue;
            };
            if !rest.starts_with([' ', '\t']) {
                continue;
            }
            let rest = rest.split("//").next().unwrap().trim();
            let Some((name, value)) = rest.split_once(char::is_whitespace) else {
                continue;
            };
            if !is_identifier(name) {
                continue;
            }
            let mut value = value.trim();
            if let Some(inner) = value.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
                value = inner.trim();
            }
            let value = value.strip_suffix('L').unwrap_or(value);
            let parsed = match value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
            {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => value.parse::<u64>().ok(),
            };
            if let Some(parsed) = parsed {
                out.push((name.to_owned(), parsed));
            }
        }
        out
    }

    fn table(rows: &str) -> String {
        format!("# comment\n{FAMILIES_HEADER}\n{rows}")
    }

    #[test]
    fn bundled_families_parse_and_look_up() {
        let table = families().unwrap();
        assert!(table.rows().len() >= 30);
        let row = table.get("KERNEL32.DLL", "DeviceIoControl", 2).unwrap();
        assert_eq!(
            (row.parameter.as_str(), row.family),
            ("dwIoControlCode", Family::Ioctl)
        );
        let row = table.get("user32", "SendMessageW", 2).unwrap();
        assert_eq!(
            (row.parameter.as_str(), row.family),
            ("Msg", Family::WindowMessage)
        );
        assert_eq!(
            table.get("kernel32", "SetLastError", 1).unwrap().family,
            Family::Win32Error
        );
        assert_eq!(
            table
                .get("ntdll", "NtDeviceIoControlFile", 6)
                .unwrap()
                .family,
            Family::Ioctl
        );
        assert!(table.get("user32", "SendMessageW", 3).is_none());
        assert!(table.get("user32", "sendmessagew", 2).is_none());
    }

    /// Each Win32 family row names the parameter at that position of the
    /// bundled metadata prototype, on both x86 and x64, and a typed
    /// parameter's type agrees with the row's family.
    #[test]
    fn win32_family_rows_match_metadata_prototypes() {
        let mut checked = 0;
        for row in families().unwrap().rows() {
            if row.source != FamilySource::Win32Metadata {
                continue;
            }
            for machine in [I386, AMD64] {
                let prototype = crate::win32_api::prototype(machine, &row.module, &row.function)
                    .unwrap_or_else(|| panic!("no prototype for {}!{}", row.module, row.function));
                let parameter = prototype
                    .parameters
                    .get(usize::from(row.position) - 1)
                    .unwrap_or_else(|| panic!("{}: no parameter {}", row.function, row.position));
                assert_eq!(parameter.name, row.parameter, "{}", row.function);
                if let Some(family) = Family::from_type(&parameter.ty) {
                    assert_eq!(family, row.family, "{}", row.function);
                }
            }
            checked += 1;
        }
        assert!(checked >= 30, "{checked}");
    }

    /// `Nt*` rows are checked against T08-P4's `native_api` table when it
    /// lists the export; otherwise the check is skipped with a message (the
    /// ignored header test still covers them).
    #[test]
    fn nt_family_rows_match_native_api_table_if_present() {
        for row in families().unwrap().rows() {
            if !matches!(row.source, FamilySource::Header { .. }) {
                continue;
            }
            assert_eq!(row.module, "ntdll");
            let Some(prototype) = crate::native_api::prototype(&row.function) else {
                eprintln!(
                    "skipped: native_api lists no {}; {} parameter {} not checked against it",
                    row.function, row.parameter, row.position
                );
                continue;
            };
            let (position, parameter) = prototype
                .parameter(&row.parameter)
                .unwrap_or_else(|| panic!("{} has no {}", row.function, row.parameter));
            assert_eq!(position, usize::from(row.position), "{}", row.function);
            if let Some(family) = Family::from_type(&parameter.ty) {
                assert_eq!(family, row.family);
            }
        }
    }

    /// Header-cited rows against the cited Windows Kits declaration:
    /// `cargo test -p aletheia-core annotate -- --ignored`.
    #[test]
    #[ignore = "reads the Windows Kits headers installed on this machine"]
    fn nt_family_rows_match_windows_kits_declarations() {
        let Some(root) = kits_root() else {
            return;
        };
        for row in families().unwrap().rows() {
            let FamilySource::Header { path, name, .. } = &row.source else {
                continue;
            };
            let text =
                String::from_utf8_lossy(&std::fs::read(root.join(path)).unwrap()).into_owned();
            let at = text
                .match_indices(name.as_str())
                .map(|(at, _)| at)
                .find(|&at| {
                    let before = text[..at].chars().next_back();
                    !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                        && text[at + name.len()..].trim_start().starts_with('(')
                        && text[..at].trim_end().ends_with("NTAPI")
                })
                .unwrap_or_else(|| panic!("no NTAPI declaration of {name} in {path}"));
            let open = at + text[at..].find('(').unwrap();
            let close = open + text[open..].find(')').unwrap();
            let parameters: Vec<&str> = text[open + 1..close].split(',').collect();
            let declared = parameters[usize::from(row.position) - 1]
                .split_whitespace()
                .rfind(|word| *word != "OPTIONAL")
                .unwrap();
            assert_eq!(declared, row.parameter, "{name} in {path}");
        }
    }

    #[test]
    fn malformed_family_rows_are_rejected() {
        let ok = "user32\tSendMessageW\t2\tMsg\twindow_message\twin32metadata\n";
        assert!(parse_families(table(ok).as_bytes()).is_ok());
        for (rows, expected) in [
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\n",
                RowProblem::Columns,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\twin32metadata\tx\n",
                RowProblem::Columns,
            ),
            (
                "User32\tSendMessageW\t2\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Module,
            ),
            (
                "user32.dll\tSendMessageW\t2\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Module,
            ),
            (
                "user32\tSend-MessageW\t2\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Function,
            ),
            (
                "user32\t\t2\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Function,
            ),
            (
                "user32\tSendMessageW\t0\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Position,
            ),
            (
                "user32\tSendMessageW\t02\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Position,
            ),
            (
                "user32\tSendMessageW\t+2\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Position,
            ),
            (
                "user32\tSendMessageW\t33\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Position,
            ),
            (
                "user32\tSendMessageW\t-1\tMsg\twindow_message\twin32metadata\n",
                RowProblem::Position,
            ),
            (
                "user32\tSendMessageW\t2\tM sg\twindow_message\twin32metadata\n",
                RowProblem::Parameter,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\tmessage\twin32metadata\n",
                RowProblem::Family,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\tWindow_Message\twin32metadata\n",
                RowProblem::Family,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tmetadata\n",
                RowProblem::Source,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tsdk:um/winuser.h\n",
                RowProblem::Source,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tddk:um/a.h#F\n",
                RowProblem::Source,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tsdk:../a.h#F\n",
                RowProblem::Source,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tsdk:/a.h#F\n",
                RowProblem::Source,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tsdk:um//a.h#F\n",
                RowProblem::Source,
            ),
            (
                "user32\tSendMessageW\t2\tMsg\twindow_message\tsdk:um/a.h#F-1\n",
                RowProblem::Source,
            ),
        ] {
            match parse_families(table(rows).as_bytes()) {
                Err(TableError::Row { line, problem, .. }) => {
                    assert_eq!((line, problem), (3, expected), "{rows:?}")
                }
                other => panic!("{rows:?}: {other:?}"),
            }
        }
        let order = |rows: &str| match parse_families(table(rows).as_bytes()) {
            Err(TableError::Row { line, problem, .. }) => Some((line, problem)),
            _ => None,
        };
        let a = "user32\tSendMessageA\t2\tMsg\twindow_message\twin32metadata\n";
        let w2 = "user32\tSendMessageW\t2\tMsg\twindow_message\twin32metadata\n";
        let w3 = "user32\tSendMessageW\t3\twParam\twindow_message\twin32metadata\n";
        let k = "kernel32\tSetLastError\t1\tdwErrCode\twin32_error\twin32metadata\n";
        assert_eq!(order(&format!("{a}{w2}{w3}")), None);
        assert_eq!(order(&format!("{w2}{a}")), Some((4, RowProblem::Order)));
        assert_eq!(order(&format!("{w3}{w2}")), Some((4, RowProblem::Order)));
        assert_eq!(order(&format!("{w2}{w2}")), Some((4, RowProblem::Order)));
        assert_eq!(order(&format!("{a}{k}")), Some((4, RowProblem::Order)));
        let source =
            "ntdll\tNtFsControlFile\t6\tFsControlCode\tioctl\twdk:km/ntifs.h#NtFsControlFile\n";
        let parsed = parse_families(table(source).as_bytes()).unwrap();
        assert_eq!(
            parsed.rows()[0].source,
            FamilySource::Header {
                kit: "wdk".into(),
                path: "km/ntifs.h".into(),
                name: "NtFsControlFile".into()
            }
        );
    }

    #[test]
    fn family_table_framing_and_limits_are_enforced() {
        assert!(matches!(
            parse_families(b""),
            Err(TableError::MissingHeader)
        ));
        assert!(matches!(
            parse_families(b"# only\n"),
            Err(TableError::MissingHeader)
        ));
        assert!(matches!(
            parse_families(FAMILIES_HEADER.as_bytes()),
            Err(TableError::MissingFinalNewline)
        ));
        assert!(matches!(
            parse_families(b"module\tfunction\n"),
            Err(TableError::Header { line: 1, .. })
        ));
        assert!(matches!(
            parse_families(format!("{FAMILIES_HEADER}\r\n").as_bytes()),
            Err(TableError::CarriageReturn { line: 1 })
        ));
        assert!(matches!(
            parse_families(&[0xFF, b'\n']),
            Err(TableError::NotUtf8)
        ));
        assert!(matches!(
            parse_families(&vec![b'#'; MAX_FAMILIES_BYTES + 1]),
            Err(TableError::TooLarge { .. })
        ));
        let mut rows = String::new();
        for index in 0..=MAX_FAMILY_ROWS {
            rows.push_str(&format!("m\tF{index:05}\t1\tp\tioctl\twin32metadata\n"));
        }
        assert!(matches!(
            parse_families(table(&rows).as_bytes()),
            Err(TableError::TooManyRows {
                limit: MAX_FAMILY_ROWS
            })
        ));
        assert!(
            parse_families(table("").as_bytes())
                .unwrap()
                .rows()
                .is_empty()
        );
    }

    #[test]
    fn table_mutations_never_panic() {
        for variant in
            crate::test_mutations::byte_mutations(BUNDLED_FAMILIES, 2048, 0x7a4d_1c2b_93e5_0f61)
        {
            let _ = parse_families(&variant);
        }
        let device_types = include_bytes!("../data/annotate/device_types.tsv");
        for variant in
            crate::test_mutations::byte_mutations(device_types, 2048, 0x2c6f_8e13_5b7d_a409)
        {
            let _ = ioctl::parse_device_types(&variant);
        }
    }

    fn operand(rva: u32, operand: u8) -> Anchor {
        Anchor::Operand {
            instruction_rva: rva,
            operand,
        }
    }

    fn typed(function: &str, position: u16, ty: &str) -> Basis {
        Basis::ParameterType {
            function: function.into(),
            position,
            ty: ty.into(),
        }
    }

    fn family_basis(module: &str, function: &str, position: u16) -> Basis {
        Basis::ParameterFamily {
            module: module.into(),
            function: function.into(),
            position,
        }
    }

    #[test]
    fn access_denied_is_named_through_the_win32_error_enum() {
        let evidence = vec![Source {
            va: 0x1_4000_1000,
            rva: Some(0x1000),
            byte_len: 5,
        }];
        let annotation = annotate_value(
            AMD64,
            Anchor::Argument {
                call_rva: 0x1005,
                position: 1,
            },
            Family::Win32Error,
            5,
            typed("SetLastError", 1, "WIN32_ERROR"),
            evidence.clone(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(annotation.text, "ERROR_ACCESS_DENIED");
        assert_eq!(annotation.names, ["ERROR_ACCESS_DENIED"]);
        assert_eq!(annotation.kind, Kind::StatusCode);
        assert_eq!(annotation.claim.label, ClaimLabel::Proved);
        assert_eq!(
            annotation.claim.method,
            "parameter 1 of SetLastError is typed WIN32_ERROR"
        );
        assert_eq!(annotation.evidence, evidence);
        let json = serde_json::to_value(&annotation).unwrap();
        assert_eq!(json["anchor"]["kind"], "argument");
        assert_eq!(json["basis"]["kind"], "parameter_type");
        assert_eq!(json["claim"]["label"], "proved");
        assert_eq!(json["family"], "win32_error");
        let back: Annotation = serde_json::from_value(json).unwrap();
        assert_eq!(back, annotation);
    }

    #[test]
    fn family_rows_and_result_compares_type_values() {
        let options = Options::default();
        let ioctl = annotate_value(
            AMD64,
            operand(0x2000, 1),
            Family::Ioctl,
            0x002D_1400,
            family_basis("kernel32.dll", "DeviceIoControl", 2),
            Vec::new(),
            &options,
        )
        .unwrap();
        assert_eq!(
            ioctl.text,
            "CTL_CODE(FILE_DEVICE_MASS_STORAGE, 0x500, METHOD_BUFFERED, FILE_ANY_ACCESS)"
        );
        assert_eq!(ioctl.kind, Kind::Ioctl);
        let message = annotate_value(
            AMD64,
            operand(0x2010, 1),
            Family::WindowMessage,
            0x0410,
            family_basis("user32", "SendMessageW", 2),
            Vec::new(),
            &options,
        )
        .unwrap();
        assert_eq!(message.text, "WM_USER+0x10");
        // A sign-extended `cmp rax, imm32` value narrows to 32 bits.
        let compare = annotate_value(
            AMD64,
            operand(0x2020, 1),
            Family::Hresult,
            0xFFFF_FFFF_8007_00B7,
            Basis::ResultCompare {
                function: "CoCreateInstance".into(),
                result_type: "HRESULT".into(),
            },
            Vec::new(),
            &options,
        )
        .unwrap();
        assert_eq!(compare.value, 0x8007_00B7);
        assert_eq!(compare.text, "HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)");
        assert_eq!(compare.claim.label, ClaimLabel::Proved);
    }

    #[test]
    fn values_without_a_matching_basis_are_refused() {
        let options = Options::default();
        let refuse = |family, value, basis| {
            annotate_value(
                AMD64,
                operand(0x10, 0),
                family,
                value,
                basis,
                Vec::new(),
                &options,
            )
            .unwrap_err()
        };
        assert_eq!(
            refuse(Family::Ntstatus, 0xC000_0022, Basis::Untyped),
            Refusal::UntypedDisabled
        );
        assert_eq!(
            refuse(
                Family::Ntstatus,
                0xC000_0022,
                typed("GetLastError", 1, "uint32_t")
            ),
            Refusal::FamilyMismatch {
                expected: Family::Ntstatus,
                found: None
            }
        );
        assert_eq!(
            refuse(
                Family::Ntstatus,
                0x8007_0005,
                typed("CoCreateInstance", 1, "HRESULT")
            ),
            Refusal::FamilyMismatch {
                expected: Family::Ntstatus,
                found: Some(Family::Hresult)
            }
        );
        assert_eq!(
            refuse(
                Family::WindowMessage,
                0x0C,
                family_basis("kernel32", "DeviceIoControl", 2)
            ),
            Refusal::FamilyMismatch {
                expected: Family::WindowMessage,
                found: Some(Family::Ioctl)
            }
        );
        assert_eq!(
            refuse(
                Family::Ioctl,
                0x0022_0000,
                family_basis("kernel32", "DeviceIoControl", 3)
            ),
            Refusal::NoFamilyRow {
                module: "kernel32".into(),
                function: "DeviceIoControl".into(),
                position: 3
            }
        );
        assert_eq!(
            refuse(
                Family::Ioctl,
                0x0022_0000,
                family_basis("kernel32", "DeviceIoControl", 0)
            ),
            Refusal::ZeroPosition
        );
        assert_eq!(
            refuse(
                Family::Win32Error,
                5,
                typed("SetLastError", 0, "WIN32_ERROR")
            ),
            Refusal::ZeroPosition
        );
        assert_eq!(
            refuse(
                Family::Ntstatus,
                0xC000_0022,
                Basis::SegmentBase {
                    segment: Segment::Gs,
                    displacement: 0x60
                }
            ),
            Refusal::BasisNotApplicable {
                family: Family::Ntstatus
            }
        );
        for wide in [
            0x1_0000_0000_u64,
            0xFFFF_FFFF_0000_0001,
            0x8000_0000_0000_0000,
        ] {
            assert_eq!(
                refuse(
                    Family::Win32Error,
                    wide,
                    typed("SetLastError", 1, "WIN32_ERROR")
                ),
                Refusal::ValueTooWide { value: wide }
            );
        }
    }

    #[test]
    fn untyped_annotations_are_opt_in_and_heuristic() {
        let options = Options { untyped: true };
        let annotation = annotate_value(
            AMD64,
            operand(0x10, 1),
            Family::Ntstatus,
            0xC007_0005,
            Basis::Untyped,
            vec![
                Source {
                    va: 0,
                    rva: None,
                    byte_len: 1,
                };
                MAX_EVIDENCE + 4
            ],
            &options,
        )
        .unwrap();
        assert_eq!(annotation.claim.label, ClaimLabel::Heuristic);
        assert_eq!(annotation.text, "NTSTATUS_FROM_WIN32(ERROR_ACCESS_DENIED)");
        assert_eq!(annotation.evidence.len(), MAX_EVIDENCE);
        let tagged = annotate_value(
            AMD64,
            operand(0x10, 1),
            Family::Ntstatus,
            0,
            Basis::RoleTag {
                tag: "status".into(),
            },
            Vec::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(tagged.claim.label, ClaimLabel::Heuristic);
    }

    #[test]
    fn provider_looks_up_operands_and_falls_back_to_call_anchors() {
        let make = |anchor, value| {
            annotate_value(
                AMD64,
                anchor,
                Family::Win32Error,
                value,
                typed("SetLastError", 1, "WIN32_ERROR"),
                Vec::new(),
                &Options::default(),
            )
            .unwrap()
        };
        let base = 0x1_4000_0000;
        let annotations = vec![
            make(
                Anchor::Argument {
                    call_rva: 0x3000,
                    position: 2,
                },
                2,
            ),
            make(operand(0x1000, 1), 5),
            make(Anchor::Call { call_rva: 0x3000 }, 3),
            make(
                Anchor::Argument {
                    call_rva: 0x3000,
                    position: 1,
                },
                183,
            ),
            make(operand(0x1000, 0), 2),
        ];
        let mut reversed = annotations.clone();
        reversed.reverse();
        for provider in [
            Provider::new(base, annotations),
            Provider::new(base, reversed),
        ] {
            assert_eq!(provider.annotation(base + 0x1000, 1).unwrap().value, 5);
            assert_eq!(provider.annotation(base + 0x1000, 0).unwrap().value, 2);
            assert!(provider.annotation(base + 0x1000, 2).is_none());
            assert_eq!(provider.annotation(base + 0x3000, 0).unwrap().value, 183);
            assert!(provider.annotation(base + 0x3000, 1).is_none());
            assert!(provider.annotation(base + 0x2000, 0).is_none());
            assert!(provider.annotation(base - 1, 0).is_none());
            assert!(provider.annotation(base + 0x1_0000_0000, 0).is_none());
            assert_eq!(provider.omitted_by_limit(), 0);
            assert_eq!(provider.annotations().len(), 5);
        }
    }
}
