//! MSVC `printf`-family format strings and the callees that take them (suite
//! plan T18 §4.7).
//!
//! [`parse`] reads one format string under a [`Grammar`] and returns a
//! [`FormatSpec`]: the class of every variadic argument the format consumes,
//! in order ([`VarArg`]), one [`Conversion`] record per conversion
//! specification, and [`Diagnostic`]s. T07 keeps per-site argument counts from
//! it and T06 takes the argument types. The format text itself comes from a
//! literal, a decoded string, or a resource; this module never reads memory.
//!
//! ## Grammars
//!
//! The CRT grammar ([`Dialect::Ucrt`], [`Dialect::Msvcrt`]) is
//! `%[flags][width][.precision][size]type` as Microsoft documents it in
//! "Format specification syntax: printf and wprintf functions":
//! - flags `-`, `+`, `0`, space, `#`, any number in any order;
//! - width and precision a decimal number or `*`; each `*` consumes an `int`
//!   argument ([`VarArg::Width`], then [`VarArg::Precision`]) before the
//!   value; a number above `i32::MAX` is refused;
//! - size `hh h l ll L I I32 I64 j z t w` (`I`, `z` and `t` take the pointer
//!   width), and in the UCRT also `T`, the function's own character width;
//! - conversions `d i u o x X c C s S Z p n e E f F g G a A`, and `%%`.
//!
//! Sizes on conversions the documentation's size table does not list for
//! them are read the way the UCRT source (`corecrt_internal_stdio_output.h`,
//! Windows Kits 10.0.26100.0) reads them and flagged
//! [`DiagnosticKind::UndocumentedSize`]: a floating conversion takes a
//! `double` whatever its size, `%p` a pointer, and `c C s S Z` the width they
//! have with no size unless the size is `h`, `l`, `w` or `T`. An `I` that is
//! not `I32`, `I64` or followed by one of `diouxX` sets no size (`%Is` is
//! `%s`, `%Ihd` is `%hd`) and is flagged [`DiagnosticKind::IgnoredSize`]. The
//! UCRT rejects only `L`, `w` and `T` on an integer conversion or `%n`, which
//! are [`DiagnosticKind::InvalidSize`] errors. `msvcrt.dll` has no published
//! source, so in [`Dialect::Msvcrt`] every undocumented pair, and a bare `I`
//! before anything but `diouxX`, stops the parse with
//! [`DiagnosticKind::UnverifiedSize`] rather than guessing. The UCRT's
//! `_CRT_INTERNAL_PRINTF_LEGACY_MSVCRT_COMPATIBILITY` option, which makes it
//! skip `F` and `N` size prefixes, is not modeled: `F` reads as `%F` and `N`
//! as an unknown conversion, the behaviour without that option.
//!
//! `c`, `s` mean the function's own character width and `C`, `S` the other
//! one (Microsoft's legacy wide specifiers); `h` forces narrow and `l` or `w`
//! wide. UCRT callers that clear `_CRT_INTERNAL_PRINTF_LEGACY_WIDE_SPECIFIERS`
//! ([`LEGACY_WIDE_SPECIFIERS`]) in the options word get the ISO meaning in
//! wide functions instead: `%s` narrow and `%S` wide
//! ([`Grammar::iso_wide_specifiers`]). `%Z` takes an `ANSI_STRING` or
//! `UNICODE_STRING` ([`VarArg::CountedStr`]): with no size prefix the UCRT
//! reads it like `%S` (its documented "known issue"), `msvcrt.dll` as an
//! `ANSI_STRING`. Floating conversions take a 64-bit `double` with no prefix
//! or `l`/`L` (MSVC's `long double` is a `double`). `%n` consumes a pointer
//! and is reported with [`DiagnosticKind::CountOutput`]: the CRT rejects it
//! unless `_set_printf_count_output` enabled it. Positional parameters
//! (`%1$d`, the `_p` functions) are not part of this grammar.
//!
//! Any other malformed specification (an unknown conversion character, two
//! sizes, `%` after flags, a truncated or overflowing field) is a
//! [`Severity::Error`] and ends classification: [`FormatSpec::complete`] is
//! false and `args` holds the arguments before it. The validating functions
//! (the `_s` forms) invoke the invalid-parameter handler there and format
//! nothing after it. The others (`printf`, `sprintf`, ...) copy the offending
//! character and go on; a format does not say which kind of function reads
//! it, so the parser stops in both cases rather than guess. Only the
//! size/conversion pairs above and `%n` are told apart by what the CRT does.
//!
//! The `wsprintf` grammar ([`Dialect::Wsprintf`], `user32` `wsprintfA/W`
//! and `wvsprintfA/W`) is `%[-][#][0][width][.precision]type` with sizes `h`,
//! `l`, `w` and `I`, and conversions `c C d i p s S u x X`. It has no `*`, no
//! `+` or space flag, and no floating, octal, `%n` or `%Z` conversion. Its
//! documentation says a character with no meaning after `%` is copied
//! unformatted, so those consume no argument: a floating conversion is
//! reported as [`DiagnosticKind::FloatUnsupported`] (a caller that passed a
//! `double` misaligns every later argument) and anything else as a
//! [`Severity::Warning`] [`DiagnosticKind::UnknownConversion`], and parsing
//! goes on. Sizes on conversions the documentation does not list for them
//! (`%hx`, `%I64d`) are classified by width and flagged
//! [`DiagnosticKind::UndocumentedSize`].
//!
//! ## Limits
//!
//! A format of more than [`MAX_FORMAT_BYTES`] is refused before parsing, and
//! at most [`MAX_CONVERSIONS`] conversions are read; the next one stops the
//! parse with [`DiagnosticKind::ConversionLimit`]. Once [`MAX_DIAGNOSTICS`]
//! diagnostics are held (only `wsprintf` warnings on specifications that
//! consume nothing can get there), the next specification stops the parse
//! with [`DiagnosticKind::DiagnosticLimit`]. The parser scans each byte a
//! bounded number of times and never panics.
//!
//! ## Families
//!
//! [`family`] maps a callee to the [`Family`] row of the bundled
//! `data/strings/format_families.tsv`: which parameter holds the format,
//! whether the formatted arguments are variadic or a `va_list` and where,
//! where a UCRT options word is, and which [`Dialect`] and [`CharWidth`]
//! apply. Rows name imports (`msvcrt`, the UCRT `__stdio_common_v*` entry
//! points in `ucrtbase` and `api-ms-win-crt-stdio-l1-1-0`, `user32`) or
//! functions T05 names (`*`, a static or inline UCRT copy such as a COMDAT
//! `printf`). Every row in the Win32 metadata catalog cites `win32` and is
//! checked against [`crate::win32_api::prototype`] when the table loads:
//! the format parameter's position and character type, the variadic flag,
//! and the `va_list` position. [`parse_families`] reads the table under its
//! own bounds ([`MAX_TABLE_BYTES`], [`MAX_ROWS`]) and rejects malformed or
//! unsorted rows with a [`FamilyTableError`] naming the line.

use crate::win32_api;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::sync::OnceLock;

const BUNDLED: &[u8] = include_bytes!("../../data/strings/format_families.tsv");

/// Most conversion specifications read from one format.
pub const MAX_CONVERSIONS: usize = 64;
/// Most diagnostics held before the parse stops. A CRT conversion adds at
/// most two warnings, so CRT formats reach [`MAX_CONVERSIONS`] first.
pub const MAX_DIAGNOSTICS: usize = 256;
/// Longest format [`parse`] reads, in UTF-8 bytes (4,096 stored units of up
/// to four bytes each).
pub const MAX_FORMAT_BYTES: usize = 16 * 1024;
/// `_CRT_INTERNAL_PRINTF_LEGACY_WIDE_SPECIFIERS` in the UCRT options word
/// (`corecrt_stdio_config.h`).
pub const LEGACY_WIDE_SPECIFIERS: u64 = 1 << 2;
/// Largest width or precision the CRT accepts.
const MAX_NUMBER: u64 = i32::MAX as u64;

/// Which formatter reads the format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    /// The Universal CRT (Visual Studio 2015 and later).
    Ucrt,
    /// The system `msvcrt.dll`: the CRT grammar with the pre-UCRT `%Z`.
    Msvcrt,
    /// `user32` `wsprintf` and `wvsprintf`.
    Wsprintf,
}

impl Dialect {
    fn name(self) -> &'static str {
        match self {
            Self::Ucrt => "ucrt",
            Self::Msvcrt => "msvcrt",
            Self::Wsprintf => "wsprintf",
        }
    }
}

/// The code unit of the format and of the function's own strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharWidth {
    /// `char` (the `printf` functions, `wsprintfA`).
    Narrow,
    /// `wchar_t` (the `wprintf` functions, `wsprintfW`).
    Wide,
}

/// The width of `size_t`, `ptrdiff_t` and pointers on the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PointerWidth {
    #[serde(rename = "32")]
    Bits32,
    #[serde(rename = "64")]
    Bits64,
}

impl PointerWidth {
    pub fn bits(self) -> u8 {
        match self {
            Self::Bits32 => 32,
            Self::Bits64 => 64,
        }
    }

    /// The pointer width of a PE `Machine` value: x86 and ARM (Thumb-2) are
    /// 32-bit, x64 and ARM64 64-bit.
    pub fn for_machine(machine: u16) -> Option<Self> {
        match machine {
            0x14c | 0x1c4 => Some(Self::Bits32),
            0x8664 | 0xaa64 => Some(Self::Bits64),
            _ => None,
        }
    }
}

/// How [`parse`] reads a format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Grammar {
    pub dialect: Dialect,
    pub width: CharWidth,
    pub pointer: PointerWidth,
    /// UCRT only: the options word lacked [`LEGACY_WIDE_SPECIFIERS`], so a
    /// wide function reads `%c`, `%s` as narrow and `%C`, `%S` as wide. Other
    /// dialects ignore it.
    pub iso_wide_specifiers: bool,
}

impl Grammar {
    /// A grammar with Microsoft's legacy wide specifiers (the default of
    /// every MSVC build that does not define `_CRT_STDIO_ISO_WIDE_SPECIFIERS`).
    pub fn new(dialect: Dialect, width: CharWidth, pointer: PointerWidth) -> Self {
        Self {
            dialect,
            width,
            pointer,
            iso_wide_specifiers: false,
        }
    }

    /// Whether `%c` and `%s` (no size prefix) are wide.
    fn natural_wide(self) -> bool {
        self.width == CharWidth::Wide
            && !(self.dialect == Dialect::Ucrt && self.iso_wide_specifiers)
    }
}

/// The class of one variadic argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VarArg {
    /// An integer of the C type's width (an 8- or 16-bit type is passed
    /// promoted to `int`).
    Int { bits: u8, signed: bool },
    /// A `char` or `wchar_t`, passed promoted to `int`.
    Char { wide: bool },
    /// A `double` (also for `float` and MSVC's `long double`).
    Float64,
    /// A pointer: `%p`, or the integer pointer `%n` writes through.
    Pointer,
    /// A pointer to a NUL-terminated string.
    Str { wide: bool },
    /// A pointer to an `ANSI_STRING` (narrow) or `UNICODE_STRING` (wide).
    CountedStr { wide: bool },
    /// An `int` field width (`*`).
    Width,
    /// An `int` precision (`.*`).
    Precision,
}

/// A size prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Size {
    #[serde(rename = "hh")]
    Hh,
    #[serde(rename = "h")]
    H,
    #[serde(rename = "l")]
    L,
    #[serde(rename = "ll")]
    Ll,
    #[serde(rename = "L")]
    LongDouble,
    #[serde(rename = "I")]
    I,
    #[serde(rename = "I32")]
    I32,
    #[serde(rename = "I64")]
    I64,
    #[serde(rename = "j")]
    J,
    #[serde(rename = "z")]
    Z,
    #[serde(rename = "t")]
    T,
    #[serde(rename = "w")]
    W,
    /// UCRT `T`: the function's own character width (not `t`, which is
    /// [`Size::T`], `ptrdiff_t`).
    #[serde(rename = "T")]
    Tchar,
}

impl Size {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hh => "hh",
            Self::H => "h",
            Self::L => "l",
            Self::Ll => "ll",
            Self::LongDouble => "L",
            Self::I => "I",
            Self::I32 => "I32",
            Self::I64 => "I64",
            Self::J => "j",
            Self::Z => "z",
            Self::T => "t",
            Self::W => "w",
            Self::Tchar => "T",
        }
    }

    /// `Some(false)` for a narrow prefix, `Some(true)` for a wide one.
    fn character_width(self) -> Option<bool> {
        match self {
            Self::H => Some(false),
            Self::L | Self::W => Some(true),
            _ => None,
        }
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The flag characters of one specification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Flags {
    /// `-`
    pub left: bool,
    /// `+`
    pub plus: bool,
    /// space
    pub space: bool,
    /// `#`
    pub alternate: bool,
    /// `0`
    pub zero: bool,
}

/// A width or precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Amount {
    Fixed {
        value: u32,
    },
    /// `*`: an `int` argument supplies it.
    Argument,
}

/// One conversion specification that consumes arguments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversion {
    /// Byte offset of the `%` in the format.
    pub offset: usize,
    /// Bytes from the `%` through the conversion character.
    pub len: usize,
    pub flags: Flags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<Amount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<Amount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<Size>,
    pub conversion: char,
    /// Index in [`FormatSpec::args`] of the first argument it consumes.
    pub first_argument: usize,
    /// Arguments it consumes: the value, after any `*` width and precision.
    pub argument_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Classification stops here and nothing after it is classified: the
    /// formatter rejects the format, or the parser cannot tell what it
    /// consumes (see the module documentation).
    Error,
    /// Classification goes on; the call may still misbehave.
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiagnosticKind {
    #[error("format is over {limit} bytes; not parsed")]
    TooLong { limit: usize },
    #[error("more than {limit} conversions; the rest are not classified")]
    ConversionLimit { limit: usize },
    #[error("the format ends inside a conversion specification")]
    Truncated,
    #[error("{found:?} is not a conversion")]
    UnknownConversion { found: char },
    #[error("more than {limit} diagnostics; the rest are not classified")]
    DiagnosticLimit { limit: usize },
    #[error("size {size} is not valid with %{conversion}; the UCRT rejects it")]
    InvalidSize { size: Size, conversion: char },
    #[error(
        "msvcrt.dll's reading of size {size} with %{conversion} is undocumented; not classified"
    )]
    UnverifiedSize { size: Size, conversion: char },
    #[error("the UCRT ignores size {size} before %{conversion}")]
    IgnoredSize { size: Size, conversion: char },
    #[error("%% with flags, width, precision or size")]
    PercentWithFields,
    #[error("width or precision above {limit}", limit = i32::MAX)]
    NumberOverflow,
    #[error(
        "%n writes the output count; the CRT rejects it unless _set_printf_count_output enabled it"
    )]
    CountOutput,
    #[error("size {size} with %{conversion} is not documented; read as the formatter reads it")]
    UndocumentedSize { size: Size, conversion: char },
    #[error(
        "wsprintf has no floating conversion; %{conversion} is copied and consumes no argument"
    )]
    FloatUnsupported { conversion: char },
}

/// A finding at a byte offset of the format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Byte offset of the `%` that starts the specification (0 for
    /// [`DiagnosticKind::TooLong`]).
    pub offset: usize,
    pub severity: Severity,
    #[serde(flatten)]
    pub kind: DiagnosticKind,
}

/// What a format consumes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatSpec {
    /// Variadic arguments in order. When `complete` is false these are the
    /// arguments before the specification that stopped the parse.
    pub args: Vec<VarArg>,
    pub conversions: Vec<Conversion>,
    pub diagnostics: Vec<Diagnostic>,
    /// The whole format was read and every argument is classified (no
    /// [`Severity::Error`] diagnostic).
    pub complete: bool,
}

/// Classifies the arguments `text` consumes under `grammar`. Byte offsets in
/// the result index `text`.
pub fn parse(text: &str, grammar: Grammar) -> FormatSpec {
    let mut parser = Parser {
        text,
        bytes: text.as_bytes(),
        grammar,
        spec: FormatSpec {
            complete: true,
            ..FormatSpec::default()
        },
    };
    if text.len() > MAX_FORMAT_BYTES {
        parser.error(
            0,
            DiagnosticKind::TooLong {
                limit: MAX_FORMAT_BYTES,
            },
        );
        return parser.spec;
    }
    let mut at = 0;
    while let Some(found) = parser
        .bytes
        .get(at..)
        .and_then(|rest| memchr::memchr(b'%', rest))
    {
        let start = at + found;
        if parser.spec.diagnostics.len() >= MAX_DIAGNOSTICS {
            parser.error(
                start,
                DiagnosticKind::DiagnosticLimit {
                    limit: MAX_DIAGNOSTICS,
                },
            );
            break;
        }
        let next = match grammar.dialect {
            Dialect::Ucrt | Dialect::Msvcrt => parser.crt(start),
            Dialect::Wsprintf => parser.wsprintf(start),
        };
        match next {
            Some(next) => at = next,
            None => break,
        }
    }
    parser.spec
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    grammar: Grammar,
    spec: FormatSpec,
}

/// The fields of one specification, read up to the conversion character.
struct Fields {
    flags: Flags,
    width: Option<Amount>,
    precision: Option<Amount>,
    size: Option<Size>,
}

enum WsprintfClass {
    Value { arg: VarArg, documented: bool },
    Float,
    Unknown,
}

impl Parser<'_> {
    fn error(&mut self, offset: usize, kind: DiagnosticKind) {
        self.spec.complete = false;
        self.spec.diagnostics.push(Diagnostic {
            offset,
            severity: Severity::Error,
            kind,
        });
    }

    fn warn(&mut self, offset: usize, kind: DiagnosticKind) {
        self.spec.diagnostics.push(Diagnostic {
            offset,
            severity: Severity::Warning,
            kind,
        });
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.bytes.get(at).copied()
    }

    /// Every byte before `at` that the grammar consumed is ASCII, so `at` is
    /// a character boundary.
    fn char_at(&self, at: usize) -> Option<char> {
        self.text.get(at..)?.chars().next()
    }

    /// Decimal digits from `at`: the end and the value, `None` above
    /// [`MAX_NUMBER`]. The loop is bounded by the format length.
    fn number(&self, mut at: usize) -> (usize, Option<u32>) {
        let mut value = 0u64;
        let mut overflow = false;
        while let Some(digit) = self.byte(at).filter(u8::is_ascii_digit) {
            if !overflow {
                value = value * 10 + u64::from(digit - b'0');
                overflow = value > MAX_NUMBER;
            }
            at += 1;
        }
        let value = if overflow {
            None
        } else {
            u32::try_from(value).ok()
        };
        (at, value)
    }

    /// A width or precision field: `*` (when `star`) or digits. With
    /// `required`, no digits mean zero (a bare `.`).
    fn amount(&self, at: usize, star: bool, required: bool) -> (usize, Option<Amount>, bool) {
        if star && self.byte(at) == Some(b'*') {
            return (at + 1, Some(Amount::Argument), false);
        }
        let (end, value) = self.number(at);
        if end == at {
            let amount = required.then_some(Amount::Fixed { value: 0 });
            return (at, amount, false);
        }
        match value {
            Some(value) => (end, Some(Amount::Fixed { value }), false),
            None => (end, None, true),
        }
    }

    /// The size prefix at `at`: its end, the size, and whether the UCRT
    /// skipped an `I` that sets no size before it.
    fn crt_size(&self, mut at: usize) -> (usize, Option<Size>, bool) {
        let ucrt = self.grammar.dialect == Dialect::Ucrt;
        let mut ignored = false;
        // The UCRT's size state consumes such an `I` and stays in the size
        // state; each pass consumes a byte, so the loop is bounded.
        while ucrt && self.byte(at) == Some(b'I') && !self.i_sets_size(at) {
            at += 1;
            ignored = true;
        }
        let next = self.byte(at + 1);
        let (len, size) = match self.byte(at) {
            Some(b'h') if next == Some(b'h') => (2, Size::Hh),
            Some(b'h') => (1, Size::H),
            Some(b'l') if next == Some(b'l') => (2, Size::Ll),
            Some(b'l') => (1, Size::L),
            Some(b'L') => (1, Size::LongDouble),
            Some(b'j') => (1, Size::J),
            Some(b'z') => (1, Size::Z),
            Some(b't') => (1, Size::T),
            Some(b'w') => (1, Size::W),
            Some(b'T') if ucrt => (1, Size::Tchar),
            Some(b'I') => {
                let (end, size) = self.i_size(at);
                return (end, size, ignored);
            }
            _ => return (at, None, ignored),
        };
        (at + len, Some(size), ignored)
    }

    /// Whether the `I` at `at` sets a size in the UCRT: `I32`, `I64`, or `I`
    /// before one of `diouxX`.
    fn i_sets_size(&self, at: usize) -> bool {
        matches!(self.bytes.get(at + 1..at + 3), Some(b"32" | b"64"))
            || matches!(
                self.byte(at + 1),
                Some(b'd' | b'i' | b'o' | b'u' | b'x' | b'X')
            )
    }

    fn i_size(&self, at: usize) -> (usize, Option<Size>) {
        match self.bytes.get(at + 1..at + 3) {
            Some(b"32") => (at + 3, Some(Size::I32)),
            Some(b"64") => (at + 3, Some(Size::I64)),
            _ => (at + 1, Some(Size::I)),
        }
    }

    fn record(
        &mut self,
        start: usize,
        end: usize,
        fields: Fields,
        conversion: char,
        value: VarArg,
    ) -> bool {
        if self.spec.conversions.len() == MAX_CONVERSIONS {
            self.error(
                start,
                DiagnosticKind::ConversionLimit {
                    limit: MAX_CONVERSIONS,
                },
            );
            return false;
        }
        let first_argument = self.spec.args.len();
        if fields.width == Some(Amount::Argument) {
            self.spec.args.push(VarArg::Width);
        }
        if fields.precision == Some(Amount::Argument) {
            self.spec.args.push(VarArg::Precision);
        }
        self.spec.args.push(value);
        self.spec.conversions.push(Conversion {
            offset: start,
            len: end - start,
            flags: fields.flags,
            width: fields.width,
            precision: fields.precision,
            size: fields.size,
            conversion,
            first_argument,
            argument_count: self.spec.args.len() - first_argument,
        });
        true
    }

    /// One CRT specification at `start` (a `%`). The next scan position, or
    /// `None` when the parse stops.
    fn crt(&mut self, start: usize) -> Option<usize> {
        let mut at = start + 1;
        match self.byte(at) {
            None => {
                self.error(start, DiagnosticKind::Truncated);
                return None;
            }
            Some(b'%') => return Some(at + 1),
            Some(_) => {}
        }
        let mut flags = Flags::default();
        while let Some(byte) = self.byte(at) {
            match byte {
                b'-' => flags.left = true,
                b'+' => flags.plus = true,
                b' ' => flags.space = true,
                b'#' => flags.alternate = true,
                b'0' => flags.zero = true,
                _ => break,
            }
            at += 1;
        }
        let (next, width, overflow) = self.amount(at, true, false);
        at = next;
        let mut precision = None;
        let mut too_big = overflow;
        if !too_big && self.byte(at) == Some(b'.') {
            let (next, amount, overflow) = self.amount(at + 1, true, true);
            (at, precision, too_big) = (next, amount, overflow);
        }
        if too_big {
            self.error(start, DiagnosticKind::NumberOverflow);
            return None;
        }
        let (next, size, ignored) = self.crt_size(at);
        at = next;
        let Some(conversion) = self.char_at(at) else {
            self.error(start, DiagnosticKind::Truncated);
            return None;
        };
        let end = at + conversion.len_utf8();
        if conversion == '%' {
            self.error(start, DiagnosticKind::PercentWithFields);
            return None;
        }
        let msvcrt = self.grammar.dialect == Dialect::Msvcrt;
        let (value, documented) = match crt_value(conversion, size, self.grammar) {
            Ok(found) => found,
            Err(DiagnosticKind::InvalidSize { size, conversion }) if msvcrt => {
                self.error(start, DiagnosticKind::UnverifiedSize { size, conversion });
                return None;
            }
            Err(kind) => {
                self.error(start, kind);
                return None;
            }
        };
        let undocumented = size.filter(|_| !documented);
        if msvcrt && let Some(size) = undocumented {
            self.error(start, DiagnosticKind::UnverifiedSize { size, conversion });
            return None;
        }
        let fields = Fields {
            flags,
            width,
            precision,
            size,
        };
        if !self.record(start, end, fields, conversion, value) {
            return None;
        }
        if ignored {
            self.warn(
                start,
                DiagnosticKind::IgnoredSize {
                    size: Size::I,
                    conversion,
                },
            );
        }
        if let Some(size) = undocumented {
            self.warn(start, DiagnosticKind::UndocumentedSize { size, conversion });
        }
        if conversion == 'n' {
            self.warn(start, DiagnosticKind::CountOutput);
        }
        Some(end)
    }

    /// One `wsprintf` specification at `start` (a `%`).
    fn wsprintf(&mut self, start: usize) -> Option<usize> {
        let mut at = start + 1;
        match self.byte(at) {
            None => {
                self.warn(start, DiagnosticKind::Truncated);
                return None;
            }
            Some(b'%') => return Some(at + 1),
            Some(_) => {}
        }
        // The documented order is `-`, `#`, `0`, each at most once.
        let mut flags = Flags::default();
        if self.byte(at) == Some(b'-') {
            flags.left = true;
            at += 1;
        }
        if self.byte(at) == Some(b'#') {
            flags.alternate = true;
            at += 1;
        }
        if self.byte(at) == Some(b'0') {
            flags.zero = true;
            at += 1;
        }
        let (next, width, mut overflow) = self.amount(at, false, false);
        at = next;
        let mut precision = None;
        if self.byte(at) == Some(b'.') {
            let (next, amount, too_big) = self.amount(at + 1, false, true);
            (at, precision) = (next, amount);
            overflow |= too_big;
        }
        if overflow {
            self.warn(start, DiagnosticKind::NumberOverflow);
        }
        let (next, size) = match self.byte(at) {
            Some(b'h') => (at + 1, Some(Size::H)),
            Some(b'l') => (at + 1, Some(Size::L)),
            Some(b'w') => (at + 1, Some(Size::W)),
            Some(b'I') => self.i_size(at),
            _ => (at, None),
        };
        at = next;
        let Some(conversion) = self.char_at(at) else {
            self.warn(start, DiagnosticKind::Truncated);
            return None;
        };
        let end = at + conversion.len_utf8();
        match wsprintf_value(conversion, size, self.grammar) {
            WsprintfClass::Value { arg, documented } => {
                let fields = Fields {
                    flags,
                    width,
                    precision,
                    size,
                };
                if !self.record(start, end, fields, conversion, arg) {
                    return None;
                }
                if !documented && let Some(size) = size {
                    self.warn(start, DiagnosticKind::UndocumentedSize { size, conversion });
                }
            }
            WsprintfClass::Float => {
                self.warn(start, DiagnosticKind::FloatUnsupported { conversion })
            }
            WsprintfClass::Unknown => self.warn(
                start,
                DiagnosticKind::UnknownConversion { found: conversion },
            ),
        }
        Some(end)
    }
}

/// How the UCRT reads `conversion` after `size` (`type_case_*` and
/// `is_wide_character_specifier` in `corecrt_internal_stdio_output.h`): the
/// argument class, and whether Microsoft's size table lists the pair. An
/// error is a pair the UCRT rejects, or an unknown conversion.
fn crt_value(
    conversion: char,
    size: Option<Size>,
    grammar: Grammar,
) -> Result<(VarArg, bool), DiagnosticKind> {
    let invalid = |size| DiagnosticKind::InvalidSize { size, conversion };
    let natural = grammar.natural_wide();
    // (wide, documented). `h` is narrow, `l` and `w` wide, `T` the
    // function's own width; any other size reads as no size.
    let character = |opposite: bool| -> (bool, bool) {
        match size {
            Some(Size::H) => (false, true),
            Some(Size::L | Size::W) => (true, true),
            Some(Size::Tchar) => (grammar.width == CharWidth::Wide, false),
            None => (natural != opposite, true),
            Some(_) => (natural != opposite, false),
        }
    };
    // `to_integer_size` is 0 for `L`, `w` and `T`, which the integer and
    // `%n` cases reject.
    let integer_bits = || -> Result<u8, DiagnosticKind> {
        Ok(match size {
            None | Some(Size::L | Size::I32) => 32,
            Some(Size::Hh) => 8,
            Some(Size::H) => 16,
            Some(Size::Ll | Size::I64 | Size::J) => 64,
            Some(Size::I | Size::Z | Size::T) => grammar.pointer.bits(),
            Some(size @ (Size::LongDouble | Size::W | Size::Tchar)) => return Err(invalid(size)),
        })
    };
    let documented = |arg: VarArg| (arg, true);
    match conversion {
        'd' | 'i' => Ok(documented(VarArg::Int {
            bits: integer_bits()?,
            signed: true,
        })),
        'o' | 'u' | 'x' | 'X' => Ok(documented(VarArg::Int {
            bits: integer_bits()?,
            signed: false,
        })),
        // `type_case_a` reads a `double` whatever the size.
        'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'a' | 'A' => Ok((
            VarArg::Float64,
            matches!(size, None | Some(Size::L | Size::LongDouble)),
        )),
        'c' | 'C' => {
            let (wide, listed) = character(conversion == 'C');
            Ok((VarArg::Char { wide }, listed))
        }
        's' | 'S' => {
            let (wide, listed) = character(conversion == 'S');
            Ok((VarArg::Str { wide }, listed))
        }
        'Z' => {
            let (wide, listed) = match (size, grammar.dialect) {
                (None, Dialect::Msvcrt) => (false, true),
                _ => character(true),
            };
            Ok((VarArg::CountedStr { wide }, listed))
        }
        // `type_case_p` replaces the size with the pointer width.
        'p' => Ok((VarArg::Pointer, size.is_none())),
        // The documentation says a size prefix sizes the `%n` target.
        'n' => integer_bits().map(|_| documented(VarArg::Pointer)),
        found => Err(DiagnosticKind::UnknownConversion { found }),
    }
}

fn wsprintf_value(conversion: char, size: Option<Size>, grammar: Grammar) -> WsprintfClass {
    let natural = grammar.width == CharWidth::Wide;
    let wide = |opposite: bool| {
        size.and_then(Size::character_width)
            .unwrap_or(natural != opposite)
    };
    let bits = match size {
        Some(Size::H) => 16,
        Some(Size::I) => grammar.pointer.bits(),
        Some(Size::I64) => 64,
        _ => 32,
    };
    let arg = match conversion {
        'd' | 'i' => VarArg::Int { bits, signed: true },
        'u' | 'x' | 'X' => VarArg::Int {
            bits,
            signed: false,
        },
        'c' => VarArg::Char { wide: wide(false) },
        'C' => VarArg::Char { wide: wide(true) },
        's' => VarArg::Str { wide: wide(false) },
        'S' => VarArg::Str { wide: wide(true) },
        'p' => VarArg::Pointer,
        'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'a' | 'A' => return WsprintfClass::Float,
        _ => return WsprintfClass::Unknown,
    };
    // The combinations the wsprintfA page lists.
    let documented = match size {
        None => true,
        Some(Size::H) => matches!(conversion, 'c' | 'C' | 'd' | 's' | 'S' | 'u'),
        Some(Size::L) => conversion != 'p',
        Some(Size::W) => matches!(conversion, 's' | 'S'),
        Some(Size::I) => matches!(conversion, 'x' | 'X'),
        Some(_) => false,
    };
    WsprintfClass::Value { arg, documented }
}

// ---------------------------------------------------------------------------
// Families table
// ---------------------------------------------------------------------------

/// The column header row of format 1.
pub const HEADER: &str = "module\tsymbol\tformat\targuments\toptions\tdialect\twidth\tsource";
/// Largest table [`parse_families`] accepts, in bytes.
pub const MAX_TABLE_BYTES: usize = 64 * 1024;
/// Most rows [`parse_families`] accepts.
pub const MAX_ROWS: usize = 512;
/// Largest parameter position a row may name.
pub const MAX_POSITION: u8 = 16;
/// Longest module or symbol, in bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// Longest `source` column, in bytes.
pub const MAX_SOURCE_BYTES: usize = 256;
const MAX_SNIPPET_BYTES: usize = 64;
/// The module column of rows matched by name ([`Callee::Named`]).
const NAMED: &str = "*";
/// Machines a `win32` row is checked on.
const CATALOG_MACHINES: [u16; 2] = [0x14c, 0x8664];

/// Where a callee's formatted arguments are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arguments {
    /// `...`: the first formatted argument is parameter `first` (1-based).
    Variadic { first: u8 },
    /// Parameter `position` (1-based) is a `va_list`.
    VaList { position: u8 },
}

/// What a row rests on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    /// The row is in the Win32 metadata catalog and [`parse_families`]
    /// checked it against [`win32_api::prototype`].
    Win32,
    /// A declaration in a Windows Kits header, by path under the
    /// `Include/10.0.26100.0` root.
    Header { path: String, declared: String },
}

/// One callee that takes a `printf`-style format.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Family {
    /// Lowercase import module without `.dll`; `None` for a row matched by
    /// a T05 function name.
    pub module: Option<String>,
    pub symbol: String,
    /// 1-based position of the format parameter.
    pub format: u8,
    pub arguments: Arguments,
    /// 1-based position of the UCRT options word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<u8>,
    pub dialect: Dialect,
    pub width: CharWidth,
    pub source: Source,
}

impl Family {
    /// The grammar for a call on a target with `pointer`-wide pointers.
    /// `options` is the UCRT options word when the caller proved it; without
    /// it the legacy wide specifiers (the MSVC default) are assumed.
    pub fn grammar(&self, pointer: PointerWidth, options: Option<u64>) -> Grammar {
        let mut grammar = Grammar::new(self.dialect, self.width, pointer);
        grammar.iso_wide_specifiers = self.dialect == Dialect::Ucrt
            && options.is_some_and(|word| word & LEGACY_WIDE_SPECIFIERS == 0);
        grammar
    }

    /// The Win32 catalog prototype of a [`Source::Win32`] row.
    pub fn prototype(&self, machine: u16) -> Option<win32_api::Prototype> {
        match (&self.source, &self.module) {
            (Source::Win32, Some(module)) => win32_api::prototype(machine, module, &self.symbol),
            _ => None,
        }
    }

    fn key(&self) -> (&str, &str) {
        (self.module.as_deref().unwrap_or(NAMED), &self.symbol)
    }
}

/// A callee to look up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callee<'a> {
    /// An import: the module name in any case, with or without `.dll`.
    Import { module: &'a str, symbol: &'a str },
    /// A function T05 names so (a static or inline CRT copy). These rows
    /// assume the UCRT headers' C declarations, so `swprintf` is the ISO
    /// form with a count.
    Named(&'a str),
}

/// A parsed table, rows sorted by module then symbol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyTable {
    rows: Vec<Family>,
}

impl FamilyTable {
    pub fn get(&self, callee: Callee<'_>) -> Option<&Family> {
        let (module, symbol) = match callee {
            Callee::Import { module, symbol } => {
                let module = module.to_ascii_lowercase();
                let module = module.strip_suffix(".dll").unwrap_or(&module).to_owned();
                if module == NAMED {
                    return None;
                }
                (module, symbol)
            }
            Callee::Named(symbol) => (NAMED.to_owned(), symbol),
        };
        self.rows
            .binary_search_by(|row| row.key().cmp(&(module.as_str(), symbol)))
            .ok()
            .map(|index| &self.rows[index])
    }

    pub fn rows(&self) -> &[Family] {
        &self.rows
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// The bundled `data/strings/format_families.tsv`, parsed on first use.
pub fn bundled() -> Result<&'static FamilyTable, &'static FamilyTableError> {
    static TABLE: OnceLock<Result<FamilyTable, FamilyTableError>> = OnceLock::new();
    TABLE.get_or_init(|| parse_families(BUNDLED)).as_ref()
}

/// The bundled row for `callee`. `None` also when the bundled table fails
/// to parse, which a unit test rules out.
pub fn family(callee: Callee<'_>) -> Option<&'static Family> {
    bundled().ok()?.get(callee)
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FamilyTableError {
    #[error("format-family table is {size} bytes, over the {limit}-byte limit")]
    TooLarge { size: usize, limit: usize },
    #[error("format-family table is not UTF-8 (first bad byte at offset {offset})")]
    NotUtf8 { offset: usize },
    #[error("format-family table has no header row")]
    MissingHeader,
    #[error("format-family table has more than {limit} rows")]
    TooManyRows { limit: usize },
    #[error("format-family table line {line}: {problem}")]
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
    #[error("{found} tab-separated columns, expected 8")]
    Columns { found: usize },
    #[error("bad module name {0:?}")]
    Module(String),
    #[error("bad symbol {0:?}")]
    Symbol(String),
    #[error("bad format position {0:?}")]
    Format(String),
    #[error("bad arguments column {0:?}")]
    Arguments(String),
    #[error("bad options position {0:?}")]
    Options(String),
    #[error("options position on a {0} row; only ucrt rows have one")]
    OptionsDialect(&'static str),
    #[error("bad dialect {0:?}")]
    Dialect(String),
    #[error("bad width {0:?}")]
    Width(String),
    #[error("bad source {0:?}")]
    Source(String),
    #[error("the source declares {declared}, not {symbol}")]
    SourceName { symbol: String, declared: String },
    #[error("a named (*) row cannot cite win32")]
    NamedWin32,
    #[error("{module} {symbol} is in the Win32 catalog; cite win32")]
    CatalogNotCited { module: String, symbol: String },
    #[error(
        "{module} {symbol} does not resolve through win32_api::prototype on machine {machine:#x}"
    )]
    NotInCatalog {
        module: String,
        symbol: String,
        machine: u16,
    },
    #[error("{symbol}: the catalog says variadic={catalog}, the row says {row}")]
    Variadic {
        symbol: String,
        catalog: bool,
        row: bool,
    },
    #[error(
        "{symbol}: catalog parameter {position} is {found:?}, expected a {expected} format string"
    )]
    FormatParameter {
        symbol: String,
        position: u8,
        found: String,
        expected: &'static str,
    },
    #[error("{symbol}: the arguments column does not match the catalog's {parameters} parameters")]
    ArgumentsPosition { symbol: String, parameters: usize },
    #[error("duplicate row {0}")]
    Duplicate(String),
    #[error("{row} follows {previous}; rows must be sorted by module then symbol")]
    Unsorted { previous: String, row: String },
}

/// Parses a format-1 table (see `data/strings/format_families.tsv`).
pub fn parse_families(bytes: &[u8]) -> Result<FamilyTable, FamilyTableError> {
    if bytes.len() > MAX_TABLE_BYTES {
        return Err(FamilyTableError::TooLarge {
            size: bytes.len(),
            limit: MAX_TABLE_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|error| FamilyTableError::NotUtf8 {
        offset: error.valid_up_to(),
    })?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return Err(FamilyTableError::MissingHeader);
    }
    let mut header = false;
    let mut rows: Vec<Family> = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        let number = index + 1;
        let fail = |problem| FamilyTableError::Line {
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
            return Err(FamilyTableError::TooManyRows { limit: MAX_ROWS });
        }
        let row = parse_row(line).map_err(fail)?;
        if let Some(previous) = rows.last() {
            let name = |family: &Family| {
                let (module, symbol) = family.key();
                format!("{module} {symbol}")
            };
            match previous.key().cmp(&row.key()) {
                Ordering::Less => {}
                Ordering::Equal => return Err(fail(LineProblem::Duplicate(name(&row)))),
                Ordering::Greater => {
                    return Err(fail(LineProblem::Unsorted {
                        previous: name(previous),
                        row: name(&row),
                    }));
                }
            }
        }
        check_catalog(&row).map_err(fail)?;
        rows.push(row);
    }
    if !header {
        return Err(FamilyTableError::MissingHeader);
    }
    Ok(FamilyTable { rows })
}

fn parse_row(line: &str) -> Result<Family, LineProblem> {
    let columns: Vec<&str> = line.splitn(9, '\t').collect();
    let &[
        module,
        symbol,
        format,
        arguments,
        options,
        dialect,
        width,
        source,
    ] = columns.as_slice()
    else {
        return Err(LineProblem::Columns {
            found: line.split('\t').count(),
        });
    };
    let module = match module {
        NAMED => None,
        name if is_module(name) => Some(name.to_owned()),
        other => return Err(LineProblem::Module(snippet(other))),
    };
    if !is_identifier(symbol) {
        return Err(LineProblem::Symbol(snippet(symbol)));
    }
    let format_position = position(format).ok_or_else(|| LineProblem::Format(snippet(format)))?;
    let bad_arguments = || LineProblem::Arguments(snippet(arguments));
    let (kind, at) = arguments.split_once(':').ok_or_else(bad_arguments)?;
    let at = position(at)
        .filter(|&at| at > format_position)
        .ok_or_else(bad_arguments)?;
    let arguments = match kind {
        "variadic" => Arguments::Variadic { first: at },
        "va_list" => Arguments::VaList { position: at },
        _ => return Err(bad_arguments()),
    };
    let options = match options {
        "-" => None,
        text => Some(
            position(text)
                .filter(|&at| at < format_position)
                .ok_or_else(|| LineProblem::Options(snippet(text)))?,
        ),
    };
    let dialect = match dialect {
        "ucrt" => Dialect::Ucrt,
        "msvcrt" => Dialect::Msvcrt,
        "wsprintf" => Dialect::Wsprintf,
        other => return Err(LineProblem::Dialect(snippet(other))),
    };
    if options.is_some() && dialect != Dialect::Ucrt {
        return Err(LineProblem::OptionsDialect(dialect.name()));
    }
    let width = match width {
        "narrow" => CharWidth::Narrow,
        "wide" => CharWidth::Wide,
        other => return Err(LineProblem::Width(snippet(other))),
    };
    let source = parse_source(source, symbol)?;
    if source == Source::Win32 && module.is_none() {
        return Err(LineProblem::NamedWin32);
    }
    Ok(Family {
        module,
        symbol: symbol.to_owned(),
        format: format_position,
        arguments,
        options,
        dialect,
        width,
        source,
    })
}

fn parse_source(text: &str, symbol: &str) -> Result<Source, LineProblem> {
    if text == "win32" {
        return Ok(Source::Win32);
    }
    let bad = || LineProblem::Source(snippet(text));
    if text.len() > MAX_SOURCE_BYTES {
        return Err(bad());
    }
    let (path, declared) = text
        .strip_prefix("sdk:")
        .and_then(|rest| rest.split_once('#'))
        .ok_or_else(bad)?;
    let path_ok = path.ends_with(".h")
        && !path.starts_with('/')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != ".." && part != ".")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'/'));
    if !path_ok || !is_identifier(declared) {
        return Err(bad());
    }
    if declared != symbol {
        return Err(LineProblem::SourceName {
            symbol: symbol.to_owned(),
            declared: declared.to_owned(),
        });
    }
    Ok(Source::Header {
        path: path.to_owned(),
        declared: declared.to_owned(),
    })
}

/// A `win32` row must resolve through the catalog on x86 and x64 and agree
/// with it; any other row with a module must not be in the catalog.
fn check_catalog(row: &Family) -> Result<(), LineProblem> {
    let Some(module) = &row.module else {
        return Ok(());
    };
    let symbol = &row.symbol;
    if row.source != Source::Win32 {
        if CATALOG_MACHINES
            .iter()
            .any(|&machine| win32_api::prototype(machine, module, symbol).is_some())
        {
            return Err(LineProblem::CatalogNotCited {
                module: module.clone(),
                symbol: symbol.clone(),
            });
        }
        return Ok(());
    }
    for machine in CATALOG_MACHINES {
        let prototype = win32_api::prototype(machine, module, symbol).ok_or_else(|| {
            LineProblem::NotInCatalog {
                module: module.clone(),
                symbol: symbol.clone(),
                machine,
            }
        })?;
        let variadic = matches!(row.arguments, Arguments::Variadic { .. });
        if prototype.variadic != variadic {
            return Err(LineProblem::Variadic {
                symbol: symbol.clone(),
                catalog: prototype.variadic,
                row: variadic,
            });
        }
        let expected = match row.width {
            CharWidth::Narrow => "PSTR",
            CharWidth::Wide => "PWSTR",
        };
        let format = prototype.parameters.get(usize::from(row.format) - 1);
        if format.is_none_or(|parameter| parameter.ty != expected) {
            return Err(LineProblem::FormatParameter {
                symbol: symbol.clone(),
                position: row.format,
                found: format
                    .map(|parameter| parameter.ty.clone())
                    .unwrap_or_default(),
                expected,
            });
        }
        let count = prototype.parameters.len();
        let matches = match row.arguments {
            Arguments::Variadic { first } => usize::from(first) == count + 1,
            Arguments::VaList { position } => {
                usize::from(position) == count && prototype.parameters[count - 1].ty == "int8_t*"
            }
        };
        if !matches {
            return Err(LineProblem::ArgumentsPosition {
                symbol: symbol.clone(),
                parameters: count,
            });
        }
    }
    Ok(())
}

fn position(text: &str) -> Option<u8> {
    if text.is_empty() || text.len() > 2 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u8>()
        .ok()
        .filter(|&value| (1..=MAX_POSITION).contains(&value) && !text.starts_with('0'))
}

fn is_module(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_NAME_BYTES
        && !text.ends_with(".dll")
        && text
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

fn is_identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn snippet(text: &str) -> String {
    let mut end = text.len().min(MAX_SNIPPET_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const X64: PointerWidth = PointerWidth::Bits64;
    const X86: PointerWidth = PointerWidth::Bits32;

    fn ucrt(width: CharWidth) -> Grammar {
        Grammar::new(Dialect::Ucrt, width, X64)
    }

    fn narrow() -> Grammar {
        ucrt(CharWidth::Narrow)
    }

    fn wsprintf(width: CharWidth) -> Grammar {
        Grammar::new(Dialect::Wsprintf, width, X64)
    }

    fn int(bits: u8, signed: bool) -> VarArg {
        VarArg::Int { bits, signed }
    }

    fn args(text: &str, grammar: Grammar) -> Vec<VarArg> {
        let spec = parse(text, grammar);
        assert!(spec.complete, "{text:?}: {:?}", spec.diagnostics);
        assert!(
            spec.diagnostics
                .iter()
                .all(|d| d.severity == Severity::Warning),
            "{text:?}: {:?}",
            spec.diagnostics
        );
        spec.args
    }

    fn single(text: &str, grammar: Grammar) -> VarArg {
        let found = args(text, grammar);
        assert_eq!(found.len(), 1, "{text:?}: {found:?}");
        found[0]
    }

    /// The one error a format stops on: (offset, kind), and the arguments
    /// before it.
    fn stops(text: &str, grammar: Grammar) -> (usize, DiagnosticKind, Vec<VarArg>) {
        let spec = parse(text, grammar);
        assert!(!spec.complete, "{text:?} parsed: {:?}", spec.args);
        let errors: Vec<_> = spec
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{text:?}: {:?}", spec.diagnostics);
        (errors[0].offset, errors[0].kind.clone(), spec.args)
    }

    fn kinds(spec: &FormatSpec) -> Vec<(usize, Severity, DiagnosticKind)> {
        spec.diagnostics
            .iter()
            .map(|d| (d.offset, d.severity, d.kind.clone()))
            .collect()
    }

    #[test]
    fn format_crt_conversions_without_size() {
        for dialect in [Dialect::Ucrt, Dialect::Msvcrt] {
            let g = Grammar::new(dialect, CharWidth::Narrow, X64);
            let table = [
                ("%d", int(32, true)),
                ("%i", int(32, true)),
                ("%u", int(32, false)),
                ("%o", int(32, false)),
                ("%x", int(32, false)),
                ("%X", int(32, false)),
                ("%c", VarArg::Char { wide: false }),
                ("%C", VarArg::Char { wide: true }),
                ("%s", VarArg::Str { wide: false }),
                ("%S", VarArg::Str { wide: true }),
                ("%p", VarArg::Pointer),
                ("%n", VarArg::Pointer),
            ];
            for (text, expected) in table {
                assert_eq!(single(text, g), expected, "{dialect:?} {text}");
            }
            for conversion in "eEfFgGaA".chars() {
                assert_eq!(single(&format!("%{conversion}"), g), VarArg::Float64);
                assert_eq!(single(&format!("%l{conversion}"), g), VarArg::Float64);
                assert_eq!(single(&format!("%L{conversion}"), g), VarArg::Float64);
            }
        }
    }

    #[test]
    fn format_crt_integer_sizes() {
        // (prefix, bits on x86, bits on x64)
        let table: [(&str, u8, u8); 11] = [
            ("", 32, 32),
            ("hh", 8, 8),
            ("h", 16, 16),
            ("l", 32, 32),
            ("ll", 64, 64),
            ("I32", 32, 32),
            ("I64", 64, 64),
            ("j", 64, 64),
            ("I", 32, 64),
            ("z", 32, 64),
            ("t", 32, 64),
        ];
        for (prefix, bits32, bits64) in table {
            for conversion in "diouxX".chars() {
                let signed = matches!(conversion, 'd' | 'i');
                let text = format!("%{prefix}{conversion}");
                let x86 = Grammar::new(Dialect::Ucrt, CharWidth::Narrow, X86);
                assert_eq!(single(&text, x86), int(bits32, signed), "{text} x86");
                assert_eq!(single(&text, narrow()), int(bits64, signed), "{text} x64");
            }
            // Every integer size also sizes the %n target, which is a pointer.
            assert_eq!(single(&format!("%{prefix}n"), narrow()), VarArg::Pointer);
        }
    }

    #[test]
    fn format_crt_character_width_swap() {
        let wide = ucrt(CharWidth::Wide);
        let mut iso = wide;
        iso.iso_wide_specifiers = true;
        let narrow_msvcrt = Grammar::new(Dialect::Msvcrt, CharWidth::Narrow, X64);
        let wide_msvcrt = Grammar::new(Dialect::Msvcrt, CharWidth::Wide, X64);
        let mut narrow_iso = narrow();
        narrow_iso.iso_wide_specifiers = true;
        // (spec, narrow function, wide legacy, wide ISO); Some(wide?)
        let table = [
            ("c", false, true, false),
            ("C", true, false, true),
            ("hc", false, false, false),
            ("hC", false, false, false),
            ("lc", true, true, true),
            ("lC", true, true, true),
            ("wc", true, true, true),
            ("wC", true, true, true),
        ];
        for (spec, n, w, i) in table {
            let text = format!("%{spec}");
            assert_eq!(single(&text, narrow()), VarArg::Char { wide: n }, "{text}");
            assert_eq!(
                single(&text, narrow_iso),
                VarArg::Char { wide: n },
                "{text}"
            );
            assert_eq!(single(&text, wide), VarArg::Char { wide: w }, "{text}");
            assert_eq!(single(&text, iso), VarArg::Char { wide: i }, "{text}");
            assert_eq!(single(&text, narrow_msvcrt), VarArg::Char { wide: n });
            assert_eq!(single(&text, wide_msvcrt), VarArg::Char { wide: w });
            let text = text.replace(['c', 'C'], if spec.ends_with('c') { "s" } else { "S" });
            assert_eq!(single(&text, narrow()), VarArg::Str { wide: n }, "{text}");
            assert_eq!(single(&text, wide), VarArg::Str { wide: w }, "{text}");
            assert_eq!(single(&text, iso), VarArg::Str { wide: i }, "{text}");
            assert_eq!(single(&text, wide_msvcrt), VarArg::Str { wide: w });
        }
    }

    #[test]
    fn format_crt_counted_strings() {
        let wide = ucrt(CharWidth::Wide);
        let mut iso = wide;
        iso.iso_wide_specifiers = true;
        let msvcrt_n = Grammar::new(Dialect::Msvcrt, CharWidth::Narrow, X64);
        let msvcrt_w = Grammar::new(Dialect::Msvcrt, CharWidth::Wide, X64);
        let counted = |wide| VarArg::CountedStr { wide };
        // UCRT: a bare %Z reads like %S.
        assert_eq!(single("%Z", narrow()), counted(true));
        assert_eq!(single("%Z", wide), counted(false));
        assert_eq!(single("%Z", iso), counted(true));
        // msvcrt.dll: a bare %Z is an ANSI_STRING.
        assert_eq!(single("%Z", msvcrt_n), counted(false));
        assert_eq!(single("%Z", msvcrt_w), counted(false));
        for g in [narrow(), wide, iso, msvcrt_n, msvcrt_w] {
            assert_eq!(single("%hZ", g), counted(false));
            assert_eq!(single("%wZ", g), counted(true));
            assert_eq!(single("%lZ", g), counted(true));
        }
    }

    /// The size and conversion a pair diagnostic names, as format text.
    fn pair(kind: &DiagnosticKind) -> Option<String> {
        match kind {
            DiagnosticKind::InvalidSize { size, conversion }
            | DiagnosticKind::UnverifiedSize { size, conversion }
            | DiagnosticKind::UndocumentedSize { size, conversion }
            | DiagnosticKind::IgnoredSize { size, conversion } => {
                Some(format!("%{size}{conversion}"))
            }
            _ => None,
        }
    }

    #[test]
    fn format_crt_invalid_sizes() {
        // `to_integer_size` is 0 for L, w and T: the integer and %n cases
        // invoke the invalid-parameter handler.
        let table = [
            "%Ld", "%wd", "%Lx", "%wu", "%Li", "%wo", "%wX", "%Ln", "%wn", "%Td", "%Tu", "%Tn",
        ];
        for text in table {
            let (offset, kind, before) = stops(&format!("{text} %d"), narrow());
            assert_eq!(offset, 0, "{text}");
            assert!(before.is_empty());
            assert!(
                matches!(kind, DiagnosticKind::InvalidSize { .. }),
                "{text}: {kind:?}"
            );
            assert_eq!(pair(&kind).as_deref(), Some(text));
        }
        // msvcrt.dll has no published source: the same pairs stop the parse
        // as unverified, not as a known rejection. T is no size there.
        let msvcrt = Grammar::new(Dialect::Msvcrt, CharWidth::Narrow, X64);
        for text in ["%Ld", "%wd", "%Lx", "%wu", "%Ln", "%wn"] {
            let (_, kind, _) = stops(text, msvcrt);
            assert!(
                matches!(kind, DiagnosticKind::UnverifiedSize { .. }),
                "{text}: {kind:?}"
            );
            assert_eq!(pair(&kind).as_deref(), Some(text));
        }
        let (_, kind, _) = stops("%Ts", msvcrt);
        assert_eq!(kind, DiagnosticKind::UnknownConversion { found: 'T' });
    }

    #[test]
    fn format_ucrt_undocumented_sizes_read_as_the_crt_reads_them() {
        let wide = ucrt(CharWidth::Wide);
        let narrow_x86 = Grammar::new(Dialect::Ucrt, CharWidth::Narrow, X86);
        // (spec, narrow function, wide function): pairs the size table does
        // not list but the UCRT formats.
        let table = [
            ("%hf", VarArg::Float64, VarArg::Float64),
            ("%hhf", VarArg::Float64, VarArg::Float64),
            ("%llf", VarArg::Float64, VarArg::Float64),
            ("%I64e", VarArg::Float64, VarArg::Float64),
            ("%zg", VarArg::Float64, VarArg::Float64),
            ("%jA", VarArg::Float64, VarArg::Float64),
            ("%wf", VarArg::Float64, VarArg::Float64),
            ("%tE", VarArg::Float64, VarArg::Float64),
            ("%hp", VarArg::Pointer, VarArg::Pointer),
            ("%lp", VarArg::Pointer, VarArg::Pointer),
            ("%I64p", VarArg::Pointer, VarArg::Pointer),
            ("%I32p", VarArg::Pointer, VarArg::Pointer),
            (
                "%hhc",
                VarArg::Char { wide: false },
                VarArg::Char { wide: true },
            ),
            (
                "%llc",
                VarArg::Char { wide: false },
                VarArg::Char { wide: true },
            ),
            (
                "%LC",
                VarArg::Char { wide: true },
                VarArg::Char { wide: false },
            ),
            (
                "%Ls",
                VarArg::Str { wide: false },
                VarArg::Str { wide: true },
            ),
            (
                "%I64s",
                VarArg::Str { wide: false },
                VarArg::Str { wide: true },
            ),
            (
                "%zS",
                VarArg::Str { wide: true },
                VarArg::Str { wide: false },
            ),
            (
                "%jZ",
                VarArg::CountedStr { wide: true },
                VarArg::CountedStr { wide: false },
            ),
            (
                "%LZ",
                VarArg::CountedStr { wide: true },
                VarArg::CountedStr { wide: false },
            ),
        ];
        for (text, in_narrow, in_wide) in table {
            for (g, expected) in [
                (narrow(), in_narrow),
                (narrow_x86, in_narrow),
                (wide, in_wide),
            ] {
                // Classification goes on past the pair.
                let spec = parse(&format!("{text}|%d"), g);
                assert!(spec.complete, "{text}: {:?}", spec.diagnostics);
                assert_eq!(spec.args, [expected, int(32, true)], "{text} {g:?}");
                assert_eq!(spec.diagnostics.len(), 1, "{text}");
                let found = &spec.diagnostics[0];
                assert_eq!((found.offset, found.severity), (0, Severity::Warning));
                assert!(
                    matches!(found.kind, DiagnosticKind::UndocumentedSize { .. }),
                    "{text}: {:?}",
                    found.kind
                );
                assert_eq!(pair(&found.kind).as_deref(), Some(text));
            }
        }
        // msvcrt.dll: the same pairs stop the parse as unverified.
        let msvcrt = Grammar::new(Dialect::Msvcrt, CharWidth::Narrow, X64);
        for (text, _, _) in table {
            let (offset, kind, before) = stops(&format!("%d{text}"), msvcrt);
            assert_eq!((offset, before), (2, vec![int(32, true)]), "{text}");
            assert!(
                matches!(kind, DiagnosticKind::UnverifiedSize { .. }),
                "{text}: {kind:?}"
            );
            assert_eq!(pair(&kind).as_deref(), Some(text));
        }
    }

    #[test]
    fn format_ucrt_ignores_an_i_that_sets_no_size() {
        let wide = ucrt(CharWidth::Wide);
        let x86 = Grammar::new(Dialect::Ucrt, CharWidth::Narrow, X86);
        // (spec, effective size, narrow x64, narrow x86, wide x64)
        let table = [
            (
                "%Is",
                None,
                VarArg::Str { wide: false },
                VarArg::Str { wide: false },
                VarArg::Str { wide: true },
            ),
            (
                "%Ic",
                None,
                VarArg::Char { wide: false },
                VarArg::Char { wide: false },
                VarArg::Char { wide: true },
            ),
            (
                "%IS",
                None,
                VarArg::Str { wide: true },
                VarArg::Str { wide: true },
                VarArg::Str { wide: false },
            ),
            (
                "%Ip",
                None,
                VarArg::Pointer,
                VarArg::Pointer,
                VarArg::Pointer,
            ),
            (
                "%If",
                None,
                VarArg::Float64,
                VarArg::Float64,
                VarArg::Float64,
            ),
            (
                "%Ihd",
                Some(Size::H),
                int(16, true),
                int(16, true),
                int(16, true),
            ),
            (
                "%IId",
                Some(Size::I),
                int(64, true),
                int(32, true),
                int(64, true),
            ),
            (
                "%IIlld",
                Some(Size::Ll),
                int(64, true),
                int(64, true),
                int(64, true),
            ),
            (
                "%Ihs",
                Some(Size::H),
                VarArg::Str { wide: false },
                VarArg::Str { wide: false },
                VarArg::Str { wide: false },
            ),
        ];
        for (text, size, n64, n32, w64) in table {
            for (g, expected) in [(narrow(), n64), (x86, n32), (wide, w64)] {
                let spec = parse(&format!("{text} %u"), g);
                assert!(spec.complete, "{text}: {:?}", spec.diagnostics);
                assert_eq!(spec.args, [expected, int(32, false)], "{text} {g:?}");
                let first = &spec.conversions[0];
                assert_eq!((first.size, first.len), (size, text.len()), "{text}");
                let conversion = first.conversion;
                assert_eq!(
                    kinds(&spec),
                    [(
                        0,
                        Severity::Warning,
                        DiagnosticKind::IgnoredSize {
                            size: Size::I,
                            conversion
                        }
                    )],
                    "{text}"
                );
            }
        }
        // An I that sets a size is not ignored.
        for text in ["%Id", "%IX", "%I32u", "%I64x", "%I32s"] {
            let spec = parse(text, narrow());
            assert!(
                spec.diagnostics
                    .iter()
                    .all(|d| !matches!(d.kind, DiagnosticKind::IgnoredSize { .. })),
                "{text}: {:?}",
                spec.diagnostics
            );
        }
        // msvcrt.dll: a bare I before anything but diouxX is unverified.
        let msvcrt = Grammar::new(Dialect::Msvcrt, CharWidth::Narrow, X64);
        let (_, kind, _) = stops("%Is", msvcrt);
        assert_eq!(
            kind,
            DiagnosticKind::UnverifiedSize {
                size: Size::I,
                conversion: 's'
            }
        );
        assert_eq!(single("%Ix", msvcrt), int(64, false));
    }

    #[test]
    fn format_ucrt_t_size_is_the_functions_own_width() {
        let wide = ucrt(CharWidth::Wide);
        let mut iso = wide;
        iso.iso_wide_specifiers = true;
        // T ignores the c/C swap and the ISO option: always the function's
        // own width.
        for spec in ["c", "C"] {
            let text = format!("%T{spec}");
            for (g, own) in [(narrow(), false), (wide, true), (iso, true)] {
                let parsed = parse(&text, g);
                assert!(parsed.complete, "{text}");
                assert_eq!(parsed.args, [VarArg::Char { wide: own }], "{text} {g:?}");
                assert_eq!(parsed.conversions[0].size, Some(Size::Tchar));
                assert_eq!(
                    kinds(&parsed),
                    [(
                        0,
                        Severity::Warning,
                        DiagnosticKind::UndocumentedSize {
                            size: Size::Tchar,
                            conversion: spec.chars().next().unwrap()
                        }
                    )]
                );
            }
        }
        for (text, own) in [("%Ts", false), ("%TS", false)] {
            assert_eq!(single(text, narrow()), VarArg::Str { wide: own });
            assert_eq!(single(text, wide), VarArg::Str { wide: !own });
            assert_eq!(single(text, iso), VarArg::Str { wide: !own });
        }
        assert_eq!(single("%TZ", narrow()), VarArg::CountedStr { wide: false });
        assert_eq!(single("%TZ", wide), VarArg::CountedStr { wide: true });
        assert_eq!(single("%Tf", narrow()), VarArg::Float64);
        assert_eq!(single("%Tp", narrow()), VarArg::Pointer);
        // Not `t` (ptrdiff_t).
        assert_eq!(single("%td", narrow()), int(64, true));
        let json = serde_json::to_value(parse("%Ts", narrow())).unwrap();
        assert_eq!(json["conversions"][0]["size"], "T");
    }

    #[test]
    fn format_star_width_and_precision_come_before_the_value() {
        let g = narrow();
        assert_eq!(args("%*d", g), [VarArg::Width, int(32, true)]);
        assert_eq!(args("%.*f", g), [VarArg::Precision, VarArg::Float64]);
        assert_eq!(
            args("%-*.*s|%5.2f|%*.3lld", g),
            [
                VarArg::Width,
                VarArg::Precision,
                VarArg::Str { wide: false },
                VarArg::Float64,
                VarArg::Width,
                int(64, true),
            ]
        );
        let spec = parse("%-*.*s|%5.2f|%*.3lld", g);
        let records: Vec<_> = spec
            .conversions
            .iter()
            .map(|c| (c.offset, c.first_argument, c.argument_count))
            .collect();
        assert_eq!(records, [(0, 0, 3), (7, 3, 1), (13, 4, 2)]);
    }

    #[test]
    fn format_conversion_record_fields() {
        let spec = parse("ab%-+ #012.5lldz", narrow());
        assert!(spec.complete);
        assert_eq!(
            spec.conversions,
            [Conversion {
                offset: 2,
                len: 13,
                flags: Flags {
                    left: true,
                    plus: true,
                    space: true,
                    alternate: true,
                    zero: true,
                },
                width: Some(Amount::Fixed { value: 12 }),
                precision: Some(Amount::Fixed { value: 5 }),
                size: Some(Size::Ll),
                conversion: 'd',
                first_argument: 0,
                argument_count: 1,
            }]
        );
        // A bare `.` is precision zero; 0 is a flag, not a width.
        let spec = parse("%0.f", narrow());
        assert_eq!(
            spec.conversions[0].precision,
            Some(Amount::Fixed { value: 0 })
        );
        assert_eq!(spec.conversions[0].width, None);
        assert!(spec.conversions[0].flags.zero);
        let spec = parse("%2147483647.2147483647d", narrow());
        assert!(spec.complete);
        assert_eq!(
            spec.conversions[0].width,
            Some(Amount::Fixed {
                value: i32::MAX as u32
            })
        );
    }

    #[test]
    fn format_percent_literal() {
        assert!(args("100%% done %%", narrow()).is_empty());
        assert_eq!(args("%%%d%%", narrow()), [int(32, true)]);
        for text in ["%5%", "%-%", "%l%", "%.2%"] {
            let (offset, kind, _) = stops(text, narrow());
            assert_eq!(
                (offset, kind),
                (0, DiagnosticKind::PercentWithFields),
                "{text}"
            );
        }
    }

    #[test]
    fn format_count_output_is_classified_and_warned() {
        let spec = parse("%s%n%d", narrow());
        assert!(spec.complete);
        assert_eq!(
            spec.args,
            [VarArg::Str { wide: false }, VarArg::Pointer, int(32, true)]
        );
        assert_eq!(
            kinds(&spec),
            [(2, Severity::Warning, DiagnosticKind::CountOutput)]
        );
    }

    #[test]
    fn format_invalid_specs_stop_with_a_diagnostic() {
        let g = narrow();
        let table: [(&str, usize, DiagnosticKind, usize); 12] = [
            ("%", 0, DiagnosticKind::Truncated, 0),
            ("abc %d %", 7, DiagnosticKind::Truncated, 1),
            ("%-08.3l", 0, DiagnosticKind::Truncated, 0),
            ("%y", 0, DiagnosticKind::UnknownConversion { found: 'y' }, 0),
            (
                "%d %I3d",
                3,
                DiagnosticKind::UnknownConversion { found: '3' },
                1,
            ),
            (
                "%lld %llld",
                5,
                DiagnosticKind::UnknownConversion { found: 'l' },
                1,
            ),
            (
                "%hhhd",
                0,
                DiagnosticKind::UnknownConversion { found: 'h' },
                0,
            ),
            (
                "%1$d",
                0,
                DiagnosticKind::UnknownConversion { found: '$' },
                0,
            ),
            (
                "%*1$d",
                0,
                DiagnosticKind::UnknownConversion { found: '1' },
                0,
            ),
            ("%2147483648d", 0, DiagnosticKind::NumberOverflow, 0),
            ("%s%.99999999999f", 2, DiagnosticKind::NumberOverflow, 1),
            (
                "%d%\u{e9}%s",
                2,
                DiagnosticKind::UnknownConversion { found: '\u{e9}' },
                1,
            ),
        ];
        for (text, offset, kind, before) in table {
            let (at, found, args) = stops(text, g);
            assert_eq!((at, &found), (offset, &kind), "{text}");
            assert_eq!(args.len(), before, "{text}");
        }
        // Nothing after the first error is classified, even valid specs.
        let spec = parse("%d %y %s %d", g);
        assert_eq!(spec.args, [int(32, true)]);
        assert_eq!(spec.conversions.len(), 1);
    }

    #[test]
    fn format_conversion_cap() {
        let at_cap = "%d".repeat(MAX_CONVERSIONS);
        let spec = parse(&at_cap, narrow());
        assert!(spec.complete);
        assert_eq!(spec.args.len(), MAX_CONVERSIONS);
        // %% and plain text do not count.
        let spec = parse(&format!("{at_cap}%%x"), narrow());
        assert!(spec.complete);
        let (offset, kind, before) = stops(&format!("{at_cap}%x%d"), narrow());
        assert_eq!(offset, 2 * MAX_CONVERSIONS);
        assert_eq!(
            kind,
            DiagnosticKind::ConversionLimit {
                limit: MAX_CONVERSIONS
            }
        );
        assert_eq!(before.len(), MAX_CONVERSIONS);
        // Star arguments do not count as conversions, but are capped with them.
        let spec = parse(&"%*.*d".repeat(MAX_CONVERSIONS + 1), narrow());
        assert!(!spec.complete);
        assert_eq!(spec.conversions.len(), MAX_CONVERSIONS);
        assert_eq!(spec.args.len(), 3 * MAX_CONVERSIONS);
        // wsprintf is capped too.
        let spec = parse(
            &"%d".repeat(MAX_CONVERSIONS + 1),
            wsprintf(CharWidth::Narrow),
        );
        assert!(!spec.complete);
        assert_eq!(spec.args.len(), MAX_CONVERSIONS);
    }

    #[test]
    fn format_diagnostic_cap() {
        let a = wsprintf(CharWidth::Narrow);
        // Specifications that consume nothing are not conversions, but their
        // warnings are capped.
        let text = "%q".repeat(MAX_DIAGNOSTICS) + "%d";
        let (offset, kind, before) = stops(&text, a);
        assert_eq!(offset, 2 * MAX_DIAGNOSTICS);
        assert_eq!(
            kind,
            DiagnosticKind::DiagnosticLimit {
                limit: MAX_DIAGNOSTICS
            }
        );
        assert!(before.is_empty());
        let spec = parse(&text, a);
        assert_eq!(spec.diagnostics.len(), MAX_DIAGNOSTICS + 1);
        let fits = "%q".repeat(MAX_DIAGNOSTICS - 1) + "%d";
        let spec = parse(&fits, a);
        assert!(spec.complete);
        assert_eq!(spec.args, [int(32, true)]);
        assert_eq!(spec.diagnostics.len(), MAX_DIAGNOSTICS - 1);
        // A CRT format reaches the conversion cap first: two warnings each.
        let (_, kind, before) = stops(&"%Ihn".repeat(MAX_CONVERSIONS + 1), narrow());
        assert_eq!(
            kind,
            DiagnosticKind::ConversionLimit {
                limit: MAX_CONVERSIONS
            }
        );
        assert_eq!(before.len(), MAX_CONVERSIONS);
    }

    #[test]
    fn format_too_long_is_refused_before_parsing() {
        let text = "%d".repeat(MAX_FORMAT_BYTES / 2 + 1);
        let spec = parse(&text, narrow());
        assert!(!spec.complete);
        assert!(spec.args.is_empty());
        assert_eq!(
            kinds(&spec),
            [(
                0,
                Severity::Error,
                DiagnosticKind::TooLong {
                    limit: MAX_FORMAT_BYTES
                }
            )]
        );
        let fits = "x".repeat(MAX_FORMAT_BYTES - 2) + "%d";
        assert_eq!(args(&fits, narrow()), [int(32, true)]);
    }

    #[test]
    fn format_wsprintf_documented_conversions() {
        let a = wsprintf(CharWidth::Narrow);
        let w = wsprintf(CharWidth::Wide);
        let x86 = Grammar::new(Dialect::Wsprintf, CharWidth::Narrow, X86);
        // (spec, wsprintfA, wsprintfW)
        let table = [
            (
                "c",
                VarArg::Char { wide: false },
                VarArg::Char { wide: true },
            ),
            (
                "C",
                VarArg::Char { wide: true },
                VarArg::Char { wide: false },
            ),
            ("d", int(32, true), int(32, true)),
            (
                "hc",
                VarArg::Char { wide: false },
                VarArg::Char { wide: false },
            ),
            (
                "hC",
                VarArg::Char { wide: false },
                VarArg::Char { wide: false },
            ),
            ("hd", int(16, true), int(16, true)),
            (
                "hs",
                VarArg::Str { wide: false },
                VarArg::Str { wide: false },
            ),
            (
                "hS",
                VarArg::Str { wide: false },
                VarArg::Str { wide: false },
            ),
            ("hu", int(16, false), int(16, false)),
            ("i", int(32, true), int(32, true)),
            ("Ix", int(64, false), int(64, false)),
            ("IX", int(64, false), int(64, false)),
            (
                "lc",
                VarArg::Char { wide: true },
                VarArg::Char { wide: true },
            ),
            (
                "lC",
                VarArg::Char { wide: true },
                VarArg::Char { wide: true },
            ),
            ("ld", int(32, true), int(32, true)),
            ("li", int(32, true), int(32, true)),
            ("ls", VarArg::Str { wide: true }, VarArg::Str { wide: true }),
            ("lS", VarArg::Str { wide: true }, VarArg::Str { wide: true }),
            ("ws", VarArg::Str { wide: true }, VarArg::Str { wide: true }),
            ("wS", VarArg::Str { wide: true }, VarArg::Str { wide: true }),
            ("lu", int(32, false), int(32, false)),
            ("lx", int(32, false), int(32, false)),
            ("lX", int(32, false), int(32, false)),
            ("p", VarArg::Pointer, VarArg::Pointer),
            ("s", VarArg::Str { wide: false }, VarArg::Str { wide: true }),
            ("S", VarArg::Str { wide: true }, VarArg::Str { wide: false }),
            ("u", int(32, false), int(32, false)),
            ("x", int(32, false), int(32, false)),
            ("X", int(32, false), int(32, false)),
        ];
        for (spec, narrow_arg, wide_arg) in table {
            let text = format!("%-#012.4{spec}");
            for (g, expected) in [(a, narrow_arg), (w, wide_arg)] {
                let found = parse(&text, g);
                assert!(found.complete);
                assert_eq!(found.args, [expected], "{text}");
                assert!(
                    found.diagnostics.is_empty(),
                    "{text}: {:?}",
                    found.diagnostics
                );
            }
        }
        assert_eq!(single("%Ix", x86), int(32, false));
        let spec = parse("%-#012.4x", a);
        assert_eq!(
            spec.conversions[0].flags,
            Flags {
                left: true,
                alternate: true,
                zero: true,
                ..Flags::default()
            }
        );
        assert_eq!(spec.conversions[0].width, Some(Amount::Fixed { value: 12 }));
    }

    #[test]
    fn format_wsprintf_undocumented_sizes_are_flagged() {
        let a = wsprintf(CharWidth::Narrow);
        let table = [
            ("%hx", int(16, false), Size::H, 'x'),
            ("%hi", int(16, true), Size::H, 'i'),
            ("%I64d", int(64, true), Size::I64, 'd'),
            ("%I32u", int(32, false), Size::I32, 'u'),
            ("%Id", int(64, true), Size::I, 'd'),
            ("%wc", VarArg::Char { wide: true }, Size::W, 'c'),
            ("%wd", int(32, true), Size::W, 'd'),
            ("%hp", VarArg::Pointer, Size::H, 'p'),
        ];
        for (text, expected, size, conversion) in table {
            let spec = parse(text, a);
            assert!(spec.complete, "{text}");
            assert_eq!(spec.args, [expected], "{text}");
            assert_eq!(
                kinds(&spec),
                [(
                    0,
                    Severity::Warning,
                    DiagnosticKind::UndocumentedSize { size, conversion }
                )],
                "{text}"
            );
        }
    }

    #[test]
    fn format_wsprintf_missing_conversions_consume_nothing() {
        let a = wsprintf(CharWidth::Narrow);
        for conversion in "eEfFgGaA".chars() {
            let text = format!("%.2{conversion} %d");
            let spec = parse(&text, a);
            assert!(spec.complete, "{text}");
            assert_eq!(spec.args, [int(32, true)], "{text}");
            assert_eq!(
                kinds(&spec),
                [(
                    0,
                    Severity::Warning,
                    DiagnosticKind::FloatUnsupported { conversion }
                )]
            );
        }
        // No `*`, `+`, space, %n, %o, %Z, hh or ll: the character after the
        // fields is copied and what follows is text.
        let table = [
            ("%*d", '*'),
            ("%+d", '+'),
            ("% d", ' '),
            ("%n", 'n'),
            ("%o", 'o'),
            ("%Z", 'Z'),
            ("%hhd", 'h'),
            ("%lld", 'l'),
            ("%#-x", '-'),
            ("%0#x", '#'),
            ("%5%", '%'),
        ];
        for (text, found) in table {
            let spec = parse(text, a);
            assert!(spec.complete, "{text}");
            assert!(spec.args.is_empty(), "{text}: {:?}", spec.args);
            assert_eq!(
                kinds(&spec),
                [(
                    0,
                    Severity::Warning,
                    DiagnosticKind::UnknownConversion { found }
                )],
                "{text}"
            );
        }
        assert!(args("%%", a).is_empty());
        let spec = parse("%d%", a);
        assert!(spec.complete);
        assert_eq!(spec.args, [int(32, true)]);
        assert_eq!(
            kinds(&spec),
            [(2, Severity::Warning, DiagnosticKind::Truncated)]
        );
        let spec = parse("%99999999999d", a);
        assert!(spec.complete);
        assert_eq!(spec.args, [int(32, true)]);
        assert_eq!(kinds(&spec)[0].2, DiagnosticKind::NumberOverflow);
    }

    #[test]
    fn format_report_serializes_with_stable_names() {
        let spec = parse("%*ls %I64x %Z %y", narrow());
        let json = serde_json::to_value(&spec).unwrap();
        assert_eq!(json["args"][0], serde_json::json!({"kind": "width"}));
        assert_eq!(
            json["args"][1],
            serde_json::json!({"kind": "str", "wide": true})
        );
        assert_eq!(
            json["args"][2],
            serde_json::json!({"kind": "int", "bits": 64, "signed": false})
        );
        assert_eq!(
            json["args"][3],
            serde_json::json!({"kind": "counted_str", "wide": true})
        );
        assert_eq!(json["conversions"][1]["size"], "I64");
        assert_eq!(
            json["diagnostics"][0],
            serde_json::json!({"offset": 14, "severity": "error", "kind": "unknown_conversion", "found": "y"})
        );
        let back: FormatSpec = serde_json::from_value(json).unwrap();
        assert_eq!(back, spec);
    }

    /// A small deterministic generator (xorshift64*).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn format_random_formats_never_panic_and_stay_bounded() {
        const ALPHABET: &[char] = &[
            '%',
            '%',
            '%',
            '-',
            '+',
            ' ',
            '#',
            '0',
            '1',
            '9',
            '*',
            '.',
            'h',
            'l',
            'L',
            'I',
            '3',
            '2',
            '6',
            '4',
            'j',
            'z',
            't',
            'T',
            'w',
            'd',
            'i',
            'u',
            'o',
            'x',
            'X',
            'c',
            'C',
            's',
            'S',
            'Z',
            'p',
            'n',
            'e',
            'f',
            'g',
            'a',
            'A',
            '$',
            'q',
            '\u{e9}',
            '\u{1f600}',
        ];
        let grammars = [
            narrow(),
            ucrt(CharWidth::Wide),
            Grammar::new(Dialect::Msvcrt, CharWidth::Wide, X86),
            Grammar::new(Dialect::Msvcrt, CharWidth::Narrow, X64),
            wsprintf(CharWidth::Narrow),
            wsprintf(CharWidth::Wide),
        ];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..4096 {
            let len = rng.below(200);
            let text: String = (0..len)
                .map(|_| ALPHABET[rng.below(ALPHABET.len())])
                .collect();
            let g = grammars[round % grammars.len()];
            let spec = parse(&text, g);
            assert!(spec.conversions.len() <= MAX_CONVERSIONS);
            assert!(spec.args.len() <= 3 * MAX_CONVERSIONS);
            assert!(spec.diagnostics.len() <= MAX_DIAGNOSTICS + 1);
            let errors = spec
                .diagnostics
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .count();
            assert!(errors <= 1, "{text:?}");
            assert_eq!(spec.complete, errors == 0, "{text:?}");
            let mut consumed = 0;
            for c in &spec.conversions {
                assert_eq!(c.first_argument, consumed);
                consumed += c.argument_count;
                assert!(text.is_char_boundary(c.offset) && text.is_char_boundary(c.offset + c.len));
                assert_eq!(&text[c.offset..=c.offset], "%");
                assert!(text[c.offset..c.offset + c.len].ends_with(c.conversion));
            }
            assert_eq!(consumed, spec.args.len(), "{text:?}");
            for d in &spec.diagnostics {
                assert!(d.offset < text.len().max(1));
            }
            // Deterministic.
            assert_eq!(parse(&text, g), spec);
        }
    }

    // ---- families ----

    fn table() -> &'static FamilyTable {
        bundled().unwrap_or_else(|error| panic!("bundled table: {error}"))
    }

    fn import<'a>(module: &'a str, symbol: &'a str) -> Callee<'a> {
        Callee::Import { module, symbol }
    }

    #[test]
    fn format_families_bundled_table_parses() {
        let rows = table().rows();
        assert_eq!(rows.len(), 101);
        let count = |module: Option<&str>| {
            rows.iter()
                .filter(|row| row.module.as_deref() == module)
                .count()
        };
        assert_eq!(count(None), 40);
        assert_eq!(count(Some("msvcrt")), 37);
        assert_eq!(count(Some("ucrtbase")), 10);
        assert_eq!(count(Some("api-ms-win-crt-stdio-l1-1-0")), 10);
        assert_eq!(count(Some("user32")), 4);
        assert!(rows.windows(2).all(|pair| pair[0].key() < pair[1].key()));
    }

    #[test]
    fn format_families_win32_rows_resolve_through_the_catalog() {
        let win32: Vec<_> = table()
            .rows()
            .iter()
            .filter(|row| row.source == Source::Win32)
            .collect();
        let names: Vec<_> = win32.iter().map(|row| row.symbol.as_str()).collect();
        assert_eq!(
            names,
            ["wsprintfA", "wsprintfW", "wvsprintfA", "wvsprintfW"]
        );
        for row in win32 {
            for machine in CATALOG_MACHINES {
                let prototype = row
                    .prototype(machine)
                    .unwrap_or_else(|| panic!("{} on {machine:#x}", row.symbol));
                let variadic = matches!(row.arguments, Arguments::Variadic { .. });
                assert_eq!(prototype.variadic, variadic, "{}", row.symbol);
                let format = &prototype.parameters[usize::from(row.format) - 1];
                let expected = if row.width == CharWidth::Wide {
                    "PWSTR"
                } else {
                    "PSTR"
                };
                assert_eq!(format.ty, expected, "{}", row.symbol);
                match row.arguments {
                    Arguments::Variadic { first } => {
                        assert_eq!(usize::from(first), prototype.parameters.len() + 1)
                    }
                    Arguments::VaList { position } => {
                        assert_eq!(usize::from(position), prototype.parameters.len());
                        assert_eq!(
                            prototype.parameters[usize::from(position) - 1].name,
                            "arglist"
                        );
                    }
                }
            }
            assert_eq!(row.dialect, Dialect::Wsprintf);
        }
        // No other row with a module is in the catalog.
        for row in table().rows() {
            if row.source != Source::Win32
                && let Some(module) = &row.module
            {
                assert!(win32_api::prototype(0x8664, module, &row.symbol).is_none());
            }
        }
    }

    #[test]
    fn format_families_lookup() {
        let row = family(import("USER32.DLL", "wsprintfW")).unwrap();
        assert_eq!(
            (row.format, row.arguments, row.dialect, row.width),
            (
                2,
                Arguments::Variadic { first: 3 },
                Dialect::Wsprintf,
                CharWidth::Wide
            )
        );
        let row = family(import("user32", "wvsprintfA")).unwrap();
        assert_eq!(row.arguments, Arguments::VaList { position: 3 });
        let row = family(import(
            "api-ms-win-crt-stdio-l1-1-0.dll",
            "__stdio_common_vfwprintf",
        ))
        .unwrap();
        assert_eq!(
            (
                row.format,
                row.arguments,
                row.options,
                row.dialect,
                row.width
            ),
            (
                3,
                Arguments::VaList { position: 5 },
                Some(1),
                Dialect::Ucrt,
                CharWidth::Wide
            )
        );
        let row = family(import("ucrtbase.dll", "__stdio_common_vsnprintf_s")).unwrap();
        assert_eq!(
            (row.format, row.arguments),
            (5, Arguments::VaList { position: 7 })
        );
        // The UCRT swprintf takes a count; msvcrt's legacy _swprintf does not.
        let row = family(Callee::Named("swprintf")).unwrap();
        assert_eq!(
            (row.format, row.arguments),
            (3, Arguments::Variadic { first: 4 })
        );
        let row = family(import("msvcrt.dll", "_swprintf")).unwrap();
        assert_eq!((row.format, row.dialect), (2, Dialect::Msvcrt));
        assert_eq!(family(import("msvcrt", "swprintf")), None);
        assert_eq!(family(import("msvcrt", "snprintf")), None);
        assert_eq!(family(Callee::Named("printf")).unwrap().format, 1);
        assert_eq!(family(import("kernel32", "printf")), None);
        assert_eq!(family(import("*", "printf")), None);
        assert_eq!(family(import("user32", "wsprintfa")), None);
    }

    #[test]
    fn format_families_grammar_follows_the_options_word() {
        let row = family(import("ucrtbase", "__stdio_common_vswprintf")).unwrap();
        let legacy = row.grammar(X64, Some(LEGACY_WIDE_SPECIFIERS | 1));
        let iso = row.grammar(X64, Some(1));
        let unknown = row.grammar(X64, None);
        assert_eq!(single("%s", legacy), VarArg::Str { wide: true });
        assert_eq!(single("%s", unknown), VarArg::Str { wide: true });
        assert_eq!(single("%s", iso), VarArg::Str { wide: false });
        assert_eq!(single("%S", iso), VarArg::Str { wide: true });
        let row = family(import("user32", "wsprintfW")).unwrap();
        assert!(!row.grammar(X86, Some(0)).iso_wide_specifiers);
        assert_eq!(single("%Ix", row.grammar(X86, None)), int(32, false));
    }

    fn line(row: &str) -> Result<FamilyTable, FamilyTableError> {
        parse_families(format!("{HEADER}\n{row}\n").as_bytes())
    }

    fn problem(row: &str) -> LineProblem {
        match line(row) {
            Err(FamilyTableError::Line { line: 2, problem }) => problem,
            other => panic!("{row:?}: {other:?}"),
        }
    }

    #[test]
    fn format_families_malformed_rows_are_rejected() {
        let good = "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf";
        assert_eq!(line(good).unwrap().len(), 1);
        type Check = fn(&LineProblem) -> bool;
        let cases: [(&str, Check); 27] = [
            ("*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow", |p| {
                matches!(p, LineProblem::Columns { found: 7 })
            }),
            (
                "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf\tx",
                |p| matches!(p, LineProblem::Columns { found: 9 }),
            ),
            (
                "User32\twsprintfA\t2\tvariadic:3\t-\twsprintf\tnarrow\twin32",
                |p| matches!(p, LineProblem::Module(_)),
            ),
            (
                "user32.dll\twsprintfA\t2\tvariadic:3\t-\twsprintf\tnarrow\twin32",
                |p| matches!(p, LineProblem::Module(_)),
            ),
            (
                "*\t1printf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#1printf",
                |p| matches!(p, LineProblem::Symbol(_)),
            ),
            (
                "*\tprintf\t0\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Format(_)),
            ),
            (
                "*\tprintf\t17\tvariadic:18\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Format(_)),
            ),
            (
                "*\tprintf\t01\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Format(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:1\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Arguments(_)),
            ),
            (
                "*\tprintf\t1\tvariadic\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Arguments(_)),
            ),
            (
                "*\tprintf\t1\tellipsis:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Arguments(_)),
            ),
            (
                "*\tprintf\t1\tva_list:99\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Arguments(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t1\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Options(_)),
            ),
            (
                "*\tsprintf\t2\tvariadic:3\t1\tmsvcrt\tnarrow\tsdk:ucrt/stdio.h#sprintf",
                |p| matches!(p, LineProblem::OptionsDialect("msvcrt")),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t-\tglibc\tnarrow\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Dialect(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t-\tucrt\tutf8\tsdk:ucrt/stdio.h#printf",
                |p| matches!(p, LineProblem::Width(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tdoc:printf",
                |p| matches!(p, LineProblem::Source(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:../stdio.h#printf",
                |p| matches!(p, LineProblem::Source(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.txt#printf",
                |p| matches!(p, LineProblem::Source(_)),
            ),
            (
                "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#wprintf",
                |p| matches!(p, LineProblem::SourceName { .. }),
            ),
            (
                "*\twsprintfA\t2\tvariadic:3\t-\twsprintf\tnarrow\twin32",
                |p| matches!(p, LineProblem::NamedWin32),
            ),
            (
                "user32\twsprintfA\t2\tvariadic:3\t-\twsprintf\tnarrow\tsdk:um/winuser.h#wsprintfA",
                |p| matches!(p, LineProblem::CatalogNotCited { .. }),
            ),
            (
                "user32\twsprintfZ\t2\tvariadic:3\t-\twsprintf\tnarrow\twin32",
                |p| matches!(p, LineProblem::NotInCatalog { machine: 0x14c, .. }),
            ),
            (
                "user32\twsprintfA\t2\tva_list:3\t-\twsprintf\tnarrow\twin32",
                |p| {
                    matches!(
                        p,
                        LineProblem::Variadic {
                            catalog: true,
                            row: false,
                            ..
                        }
                    )
                },
            ),
            (
                "shlwapi\twnsprintfA\t2\tvariadic:4\t-\twsprintf\tnarrow\twin32",
                |p| matches!(p, LineProblem::FormatParameter { position: 2, .. }),
            ),
            (
                "user32\twsprintfA\t2\tvariadic:3\t-\twsprintf\twide\twin32",
                |p| {
                    matches!(
                        p,
                        LineProblem::FormatParameter {
                            expected: "PWSTR",
                            ..
                        }
                    )
                },
            ),
            (
                "user32\twvsprintfA\t2\tva_list:4\t-\twsprintf\tnarrow\twin32",
                |p| matches!(p, LineProblem::ArgumentsPosition { parameters: 3, .. }),
            ),
        ];
        for (row, check) in cases {
            let found = problem(row);
            assert!(check(&found), "{row:?}: {found:?}");
        }
    }

    #[test]
    fn format_families_table_structure_is_checked() {
        let a = "*\tprintf\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#printf";
        let b = "*\tsprintf\t2\tvariadic:3\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#sprintf";
        let parse_text = |text: String| parse_families(text.as_bytes());
        assert!(parse_text(format!("# c\n{HEADER}\n{a}\n{b}\n")).is_ok());
        assert!(matches!(
            parse_text(format!("{HEADER}\n{b}\n{a}\n")),
            Err(FamilyTableError::Line {
                line: 3,
                problem: LineProblem::Unsorted { .. }
            })
        ));
        assert!(matches!(
            parse_text(format!("{HEADER}\n{a}\n{a}\n")),
            Err(FamilyTableError::Line {
                line: 3,
                problem: LineProblem::Duplicate(_)
            })
        ));
        assert!(matches!(
            parse_text(format!("{HEADER}\r\n{a}\n")),
            Err(FamilyTableError::Line {
                line: 1,
                problem: LineProblem::CarriageReturn
            })
        ));
        assert!(matches!(
            parse_text(format!("{HEADER}\n\n{a}\n")),
            Err(FamilyTableError::Line {
                line: 2,
                problem: LineProblem::Empty
            })
        ));
        assert!(matches!(
            parse_text(format!("{a}\n")),
            Err(FamilyTableError::Line {
                line: 1,
                problem: LineProblem::Header
            })
        ));
        assert_eq!(
            parse_text("# only\n".into()),
            Err(FamilyTableError::MissingHeader)
        );
        assert_eq!(
            parse_text(String::new()),
            Err(FamilyTableError::MissingHeader)
        );
        assert!(matches!(
            parse_families(b"module\xff\n"),
            Err(FamilyTableError::NotUtf8 { offset: 6 })
        ));
        let big = vec![b'#'; MAX_TABLE_BYTES + 1];
        assert!(matches!(
            parse_families(&big),
            Err(FamilyTableError::TooLarge { .. })
        ));
        let mut many = format!("{HEADER}\n");
        for index in 0..=MAX_ROWS {
            many.push_str(&format!(
                "*\tf{index:04}\t1\tvariadic:2\t-\tucrt\tnarrow\tsdk:ucrt/stdio.h#f{index:04}\n"
            ));
        }
        assert!(many.len() <= MAX_TABLE_BYTES);
        assert_eq!(
            parse_text(many),
            Err(FamilyTableError::TooManyRows { limit: MAX_ROWS })
        );
    }

    #[test]
    fn format_families_mutations_never_panic() {
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        let mut accepted = 0;
        for _ in 0..4096 {
            let mut bytes = BUNDLED.to_vec();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(bytes.len());
                match rng.below(3) {
                    0 => bytes[at] = rng.next() as u8,
                    1 => {
                        bytes.remove(at);
                    }
                    _ => bytes.insert(at, b"\t\n:#*-0123456789"[rng.below(16)]),
                }
            }
            if let Ok(table) = parse_families(&bytes) {
                accepted += 1;
                assert!(table.len() <= MAX_ROWS);
                assert!(
                    table
                        .rows()
                        .windows(2)
                        .all(|pair| pair[0].key() < pair[1].key())
                );
                // Whatever a mutation leaves, every accepted row keeps the
                // invariants callers index by.
                for row in table.rows() {
                    let positions = [
                        Some(row.format),
                        Some(match row.arguments {
                            Arguments::Variadic { first } => first,
                            Arguments::VaList { position } => position,
                        }),
                        row.options,
                    ];
                    for position in positions.into_iter().flatten() {
                        assert!((1..=MAX_POSITION).contains(&position), "{row:?}");
                    }
                    assert!(row.symbol.len() <= MAX_NAME_BYTES && !row.symbol.is_empty());
                    if row.source == Source::Win32 {
                        for machine in CATALOG_MACHINES {
                            assert!(row.prototype(machine).is_some(), "{row:?}");
                        }
                    }
                    let callee = match &row.module {
                        Some(module) => import(module, &row.symbol),
                        None => Callee::Named(&row.symbol),
                    };
                    assert_eq!(table.get(callee), Some(row), "{row:?}");
                }
            }
        }
        // Most mutations touch comments or names and still load: the loop
        // exercises accepted tables, not only rejections.
        assert!(accepted > 0);
    }

    /// The declaration of `name` in a header: each parameter's last token
    /// (`_Format`, `...`) and full text.
    fn header_parameters(text: &str, name: &str) -> Option<Vec<(String, String)>> {
        for marker in ["__CRTDECL ", "__cdecl "] {
            let needle = format!("{marker}{name}");
            let mut from = 0;
            while let Some(found) = text[from..].find(&needle) {
                let end = from + found + needle.len();
                from = end;
                let rest = text[end..].trim_start();
                if !rest.starts_with('(') {
                    continue;
                }
                let mut depth = 0usize;
                let (mut current, mut out) = (String::new(), Vec::new());
                for c in rest.chars().take(4096) {
                    match c {
                        '(' => {
                            depth += 1;
                            if depth == 1 {
                                continue;
                            }
                        }
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                out.push(current);
                                return Some(
                                    out.into_iter()
                                        .map(|p| {
                                            let p =
                                                p.split_whitespace().collect::<Vec<_>>().join(" ");
                                            (p.rsplit(' ').next().unwrap_or("").to_owned(), p)
                                        })
                                        .collect(),
                                );
                            }
                        }
                        ',' if depth == 1 => {
                            out.push(std::mem::take(&mut current));
                            continue;
                        }
                        _ => {}
                    }
                    current.push(c);
                }
                return None;
            }
        }
        None
    }

    /// Checks every `sdk:` row against the Windows Kits headers on this
    /// machine: the positions of `_Format`, `_Options`, `...` or `_ArgList`,
    /// and the format's character type. Run after editing the table:
    /// `cargo test -p aletheia-core format_header -- --ignored`. Set
    /// `ALETHEIA_WINDOWS_KITS_INCLUDE` to another `Include/10.0.26100.0` copy.
    #[test]
    #[ignore = "reads the Windows Kits headers installed on this machine"]
    fn format_header_rows_match_the_installed_windows_kit() {
        let root = std::env::var_os("ALETHEIA_WINDOWS_KITS_INCLUDE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0")
            });
        if !root.is_dir() {
            eprintln!(
                "skipped: no Windows Kits include root at {}",
                root.display()
            );
            return;
        }
        let mut failures = Vec::new();
        let mut checked = 0;
        for row in table().rows() {
            let Source::Header { path, declared } = &row.source else {
                continue;
            };
            checked += 1;
            let text = std::fs::read_to_string(root.join(path)).unwrap();
            let Some(parameters) = header_parameters(&text, declared) else {
                failures.push(format!("{declared}: not found in {path}"));
                continue;
            };
            let at = |name: &str| {
                parameters
                    .iter()
                    .position(|(last, _)| last == name)
                    .map(|index| index + 1)
            };
            let format = usize::from(row.format);
            if at("_Format") != Some(format) {
                failures.push(format!("{declared}: _Format at {:?}", at("_Format")));
                continue;
            }
            let wide = parameters[format - 1].1.contains("wchar_t");
            if wide != (row.width == CharWidth::Wide) {
                failures.push(format!("{declared}: width"));
            }
            let (expected, position) = match row.arguments {
                Arguments::Variadic { first } => ("...", first),
                Arguments::VaList { position } => ("_ArgList", position),
            };
            if at(expected) != Some(usize::from(position))
                || parameters.len() != usize::from(position)
            {
                failures.push(format!("{declared}: {expected} at {:?}", at(expected)));
            }
            if at("_Options") != row.options.map(usize::from) {
                failures.push(format!("{declared}: _Options at {:?}", at("_Options")));
            }
        }
        assert_eq!(checked, 97);
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
