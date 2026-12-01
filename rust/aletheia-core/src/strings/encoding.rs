//! Strict code point decoders and the bounded script table of the T18 string
//! scanner (suite plan T18 §4.3).
//!
//! Decoders read one code point at a byte offset and either return it with
//! its byte length or name why the bytes are not well formed: UTF-8 follows
//! the well-formed byte sequences of the Unicode Standard (Table 3-7), so
//! overlong forms, encoded surrogates, and values past U+10FFFF are refused;
//! UTF-16 needs surrogates paired in order; UTF-32 refuses surrogates and
//! values past U+10FFFF. Code page 1252 and 65001 (UTF-8) are decoded for
//! message tables; other code pages are not.
//!
//! A well-formed code point is text only if [`script`] knows it. The table
//! holds the UTS #31 Table 5 "Recommended Scripts" (Common, Inherited, and 28
//! scripts in modern customary use; Revision 45, Unicode 18.0) with the
//! script values of Unicode 18.0.0 `Scripts.txt`, minus control characters
//! other than TAB, LF, and CR. Unassigned, private-use, noncharacter, and
//! surrogate code points are not listed there, so they are never text.
//! Limited-use and historic scripts (Bopomofo since Unicode 17, Yi, runic,
//! cuneiform, and others) are left out: they are rare in programs and widen
//! what random 16-bit words can match.
//!
//! [`Script::systems`] gives the writing systems a script may share a run
//! with, after the UTS #39 augmented script sets: Han with Hiragana and
//! Katakana as Japanese, Han with Hangul as Korean, every other script alone.
//! Bopomofo is not in the table, so the Han-with-Bopomofo set does not arise.

use super::model::Encoding;
use serde::{Deserialize, Serialize};

/// Unicode version of the script table.
pub const UNICODE_VERSION: &str = "18.0.0";
/// Byte order mark.
pub const BOM: char = '\u{feff}';

/// Scripts the table knows. Declaration order is the bit position used by
/// [`Script::systems`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Script {
    Common,
    Inherited,
    Arabic,
    Armenian,
    Bengali,
    Cyrillic,
    Devanagari,
    Ethiopic,
    Georgian,
    Greek,
    Gujarati,
    Gurmukhi,
    Han,
    Hangul,
    Hebrew,
    Hiragana,
    Kannada,
    Katakana,
    Khmer,
    Lao,
    Latin,
    Malayalam,
    Myanmar,
    Oriya,
    Sinhala,
    Tamil,
    Telugu,
    Thaana,
    Thai,
    Tibetan,
}

/// Every writing system: the run mask before any script-bearing code point.
pub const ALL_SYSTEMS: u64 = u64::MAX;
const JAPANESE: u64 = 1 << 63;
const KOREAN: u64 = 1 << 62;

impl Script {
    /// Common and Inherited code points join a run of any script.
    pub const fn is_neutral(self) -> bool {
        matches!(self, Self::Common | Self::Inherited)
    }

    /// Han, kana, and Hangul, whose runs need only 3 code points (§4.3).
    pub const fn is_cjk(self) -> bool {
        matches!(
            self,
            Self::Han | Self::Hiragana | Self::Katakana | Self::Hangul
        )
    }

    /// Writing systems this script belongs to, as a bit mask. A run may hold
    /// two scripts only when their masks intersect.
    pub const fn systems(self) -> u64 {
        match self {
            Self::Common | Self::Inherited => ALL_SYSTEMS,
            Self::Han => (1 << Self::Han as u32) | JAPANESE | KOREAN,
            Self::Hiragana | Self::Katakana => JAPANESE,
            Self::Hangul => KOREAN,
            other => 1 << other as u32,
        }
    }
}

/// Script of a code point, or `None` when it is not text: a control other
/// than TAB, LF, or CR, an unassigned, private-use, or noncharacter code
/// point, or a script the table leaves out.
pub fn script(c: char) -> Option<Script> {
    match u32::from(c) {
        0x09 | 0x0a | 0x0d | 0x20..=0x40 | 0x5b..=0x60 | 0x7b..=0x7e => Some(Script::Common),
        0x41..=0x5a | 0x61..=0x7a => Some(Script::Latin),
        0x00..=0x7f => None,
        _ => table_script(c),
    }
}

fn table_script(c: char) -> Option<Script> {
    let value = u32::from(c);
    let index = SCRIPT_TABLE.partition_point(|&(_, end, _)| end < value);
    match SCRIPT_TABLE.get(index) {
        Some(&(start, _, script)) if start <= value => Some(script),
        _ => None,
    }
}

/// Whether a code point may appear in recovered text.
pub fn is_text(c: char) -> bool {
    script(c).is_some()
}

/// Why bytes are not one well-formed code point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodeError {
    #[error("the input ends inside a code point")]
    Truncated,
    #[error("the byte cannot start a UTF-8 sequence")]
    InvalidLead,
    #[error("a UTF-8 continuation byte is missing")]
    InvalidContinuation,
    #[error("an overlong UTF-8 form")]
    Overlong,
    #[error("an encoded surrogate code point")]
    Surrogate,
    #[error("a UTF-16 surrogate without its pair")]
    UnpairedSurrogate,
    #[error("a value past U+10FFFF")]
    OutOfRange,
    #[error("a byte the code page leaves undefined")]
    UndefinedByte,
    #[error("a code page this build does not decode")]
    UnsupportedCodePage,
}

/// One UTF-8 code point at `at`.
pub fn decode_utf8(bytes: &[u8], at: usize) -> Result<(char, usize), DecodeError> {
    let lead = *bytes.get(at).ok_or(DecodeError::Truncated)?;
    let (length, second, initial) = match lead {
        0x00..=0x7f => return Ok((char::from(lead), 1)),
        0x80..=0xbf | 0xf8..=0xff => return Err(DecodeError::InvalidLead),
        0xc0 | 0xc1 => return Err(DecodeError::Overlong),
        0xc2..=0xdf => (2, 0x80..=0xbf, u32::from(lead & 0x1f)),
        0xe0 => (3, 0xa0..=0xbf, 0),
        0xe1..=0xec | 0xee | 0xef => (3, 0x80..=0xbf, u32::from(lead & 0x0f)),
        0xed => (3, 0x80..=0x9f, 0x0d),
        0xf0 => (4, 0x90..=0xbf, 0),
        0xf1..=0xf3 => (4, 0x80..=0xbf, u32::from(lead & 0x07)),
        0xf4 => (4, 0x80..=0x8f, 4),
        0xf5..=0xf7 => return Err(DecodeError::OutOfRange),
    };
    let mut value = initial;
    for index in 1..length {
        let Some(&byte) = bytes.get(at + index) else {
            return Err(DecodeError::Truncated);
        };
        let allowed = if index == 1 {
            second.clone()
        } else {
            0x80..=0xbf
        };
        if !allowed.contains(&byte) {
            return Err(if index == 1 && (0x80..=0xbf).contains(&byte) {
                match lead {
                    0xe0 | 0xf0 => DecodeError::Overlong,
                    0xed => DecodeError::Surrogate,
                    _ => DecodeError::OutOfRange,
                }
            } else {
                DecodeError::InvalidContinuation
            });
        }
        value = (value << 6) | u32::from(byte & 0x3f);
    }
    // Every accepted sequence encodes a scalar value.
    char::from_u32(value)
        .map(|c| (c, length))
        .ok_or(DecodeError::OutOfRange)
}

fn unit16(bytes: &[u8], at: usize, big_endian: bool) -> Option<u16> {
    let pair = [*bytes.get(at)?, *bytes.get(at.checked_add(1)?)?];
    Some(if big_endian {
        u16::from_be_bytes(pair)
    } else {
        u16::from_le_bytes(pair)
    })
}

/// One UTF-16 code point at `at`: one unit, or a high and a low surrogate.
pub fn decode_utf16(
    bytes: &[u8],
    at: usize,
    big_endian: bool,
) -> Result<(char, usize), DecodeError> {
    let first = unit16(bytes, at, big_endian).ok_or(DecodeError::Truncated)?;
    match first {
        0xd800..=0xdbff => {
            let second = at
                .checked_add(2)
                .and_then(|next| unit16(bytes, next, big_endian))
                .ok_or(DecodeError::Truncated)?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(DecodeError::UnpairedSurrogate);
            }
            let value =
                0x10000 + ((u32::from(first) - 0xd800) << 10) + (u32::from(second) - 0xdc00);
            char::from_u32(value)
                .map(|c| (c, 4))
                .ok_or(DecodeError::OutOfRange)
        }
        0xdc00..=0xdfff => Err(DecodeError::UnpairedSurrogate),
        unit => char::from_u32(u32::from(unit))
            .map(|c| (c, 2))
            .ok_or(DecodeError::Surrogate),
    }
}

/// One UTF-32 code point at `at`.
pub fn decode_utf32(
    bytes: &[u8],
    at: usize,
    big_endian: bool,
) -> Result<(char, usize), DecodeError> {
    let end = at.checked_add(4).ok_or(DecodeError::Truncated)?;
    let raw: [u8; 4] = bytes
        .get(at..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(DecodeError::Truncated)?;
    let value = if big_endian {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    };
    match value {
        0xd800..=0xdfff => Err(DecodeError::Surrogate),
        0x11_0000.. => Err(DecodeError::OutOfRange),
        _ => char::from_u32(value)
            .map(|c| (c, 4))
            .ok_or(DecodeError::OutOfRange),
    }
}

/// Windows-1252 bytes 0x80..=0x9F (the WHATWG `windows-1252` index); `None`
/// marks the five undefined bytes. Every other byte maps to the code point of
/// the same value.
const CP1252_HIGH: [Option<char>; 32] = [
    Some('\u{20ac}'),
    None,
    Some('\u{201a}'),
    Some('\u{0192}'),
    Some('\u{201e}'),
    Some('\u{2026}'),
    Some('\u{2020}'),
    Some('\u{2021}'),
    Some('\u{02c6}'),
    Some('\u{2030}'),
    Some('\u{0160}'),
    Some('\u{2039}'),
    Some('\u{0152}'),
    None,
    Some('\u{017d}'),
    None,
    None,
    Some('\u{2018}'),
    Some('\u{2019}'),
    Some('\u{201c}'),
    Some('\u{201d}'),
    Some('\u{2022}'),
    Some('\u{2013}'),
    Some('\u{2014}'),
    Some('\u{02dc}'),
    Some('\u{2122}'),
    Some('\u{0161}'),
    Some('\u{203a}'),
    Some('\u{0153}'),
    None,
    Some('\u{017e}'),
    Some('\u{0178}'),
];

/// One Windows-1252 byte.
pub fn decode_cp1252(byte: u8) -> Option<char> {
    match byte {
        0x80..=0x9f => CP1252_HIGH[usize::from(byte - 0x80)],
        _ => Some(char::from(byte)),
    }
}

/// One code point of `encoding` at `at`. ASCII accepts only bytes below 0x80.
pub fn decode_at(
    encoding: Encoding,
    bytes: &[u8],
    at: usize,
) -> Result<(char, usize), DecodeError> {
    match encoding {
        Encoding::Ascii => match bytes.get(at) {
            Some(&byte) if byte < 0x80 => Ok((char::from(byte), 1)),
            Some(_) => Err(DecodeError::InvalidLead),
            None => Err(DecodeError::Truncated),
        },
        Encoding::Utf8 | Encoding::CodePage(65001) => decode_utf8(bytes, at),
        Encoding::Utf16Le => decode_utf16(bytes, at, false),
        Encoding::Utf16Be => decode_utf16(bytes, at, true),
        Encoding::Utf32Le => decode_utf32(bytes, at, false),
        Encoding::Utf32Be => decode_utf32(bytes, at, true),
        Encoding::CodePage(1252) => {
            let byte = *bytes.get(at).ok_or(DecodeError::Truncated)?;
            decode_cp1252(byte)
                .map(|c| (c, 1))
                .ok_or(DecodeError::UndefinedByte)
        }
        Encoding::CodePage(_) => Err(DecodeError::UnsupportedCodePage),
    }
}

/// The byte order mark of `encoding`, or `None` when it has none.
pub const fn bom_bytes(encoding: Encoding) -> Option<&'static [u8]> {
    match encoding {
        Encoding::Utf8 | Encoding::CodePage(65001) => Some(&[0xef, 0xbb, 0xbf]),
        Encoding::Utf16Le => Some(&[0xff, 0xfe]),
        Encoding::Utf16Be => Some(&[0xfe, 0xff]),
        Encoding::Utf32Le => Some(&[0xff, 0xfe, 0x00, 0x00]),
        Encoding::Utf32Be => Some(&[0x00, 0x00, 0xfe, 0xff]),
        Encoding::Ascii | Encoding::CodePage(_) => None,
    }
}

/// Text decoded from an exactly delimited span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    /// At most the requested number of code points.
    pub text: String,
    /// Code points in the whole span, not counting a leading BOM.
    pub units: u32,
    pub truncated: bool,
    /// The span starts with a byte order mark (not part of `text`).
    pub bom: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TextError {
    #[error("byte {offset}: {error}")]
    Malformed { offset: usize, error: DecodeError },
    #[error("byte {offset}: U+{code_point:04X} is not text")]
    NotText { offset: usize, code_point: u32 },
    #[error("code page {0} is not decoded")]
    UnsupportedCodePage(u16),
}

/// Decodes all of `bytes` as `encoding`, keeping at most `max_units` code
/// points. Every code point must be well formed and text ([`is_text`]); a
/// leading BOM is allowed and reported, a BOM anywhere else is not text.
/// Script grouping is the scanner's noise rule and is not applied here:
/// counted forms (prefixed, resource, `#US`) may mix scripts.
pub fn decode_exact(encoding: Encoding, bytes: &[u8], max_units: usize) -> Result<Text, TextError> {
    if let Encoding::CodePage(page) = encoding
        && encoding.unit_bytes().is_none()
    {
        return Err(TextError::UnsupportedCodePage(page));
    }
    let mut at = 0;
    let bom = bom_bytes(encoding).is_some_and(|mark| bytes.starts_with(mark));
    if bom {
        at = bom_bytes(encoding).map_or(0, <[u8]>::len);
    }
    let mut text = String::new();
    let mut units = 0u32;
    let mut stored = 0usize;
    while at < bytes.len() {
        let (c, length) = decode_at(encoding, bytes, at)
            .map_err(|error| TextError::Malformed { offset: at, error })?;
        if c == BOM || !is_text(c) {
            return Err(TextError::NotText {
                offset: at,
                code_point: u32::from(c),
            });
        }
        if stored < max_units {
            text.push(c);
            stored += 1;
        }
        units = units.saturating_add(1);
        at += length;
    }
    Ok(Text {
        text,
        units,
        truncated: usize::try_from(units).unwrap_or(usize::MAX) > max_units,
        bom,
    })
}

/// Code point ranges (inclusive) and their scripts, sorted and disjoint,
/// adjacent ranges of one script merged. Generated from Unicode 18.0.0
/// `Scripts.txt` (<https://www.unicode.org/Public/18.0.0/ucd/Scripts.txt>,
/// SHA-256 0071fd81b6aeae25f6e8bce8efec3066a6476a91b49bdb2f52dc76e817862a6a)
/// by selecting the UTS #31 Table 5 scripts and dropping General_Category Cc
/// except U+0009, U+000A, and U+000D.
#[rustfmt::skip]
const SCRIPT_TABLE: &[(u32, u32, Script)] = &[
    (0x0009, 0x000A, Script::Common),
    (0x000D, 0x000D, Script::Common),
    (0x0020, 0x0040, Script::Common),
    (0x0041, 0x005A, Script::Latin),
    (0x005B, 0x0060, Script::Common),
    (0x0061, 0x007A, Script::Latin),
    (0x007B, 0x007E, Script::Common),
    (0x00A0, 0x00A9, Script::Common),
    (0x00AA, 0x00AA, Script::Latin),
    (0x00AB, 0x00B9, Script::Common),
    (0x00BA, 0x00BA, Script::Latin),
    (0x00BB, 0x00BF, Script::Common),
    (0x00C0, 0x00D6, Script::Latin),
    (0x00D7, 0x00D7, Script::Common),
    (0x00D8, 0x00F6, Script::Latin),
    (0x00F7, 0x00F7, Script::Common),
    (0x00F8, 0x02B8, Script::Latin),
    (0x02B9, 0x02DF, Script::Common),
    (0x02E0, 0x02E4, Script::Latin),
    (0x02E5, 0x02E9, Script::Common),
    (0x02EC, 0x02FF, Script::Common),
    (0x0300, 0x036F, Script::Inherited),
    (0x0370, 0x0373, Script::Greek),
    (0x0374, 0x0374, Script::Common),
    (0x0375, 0x0377, Script::Greek),
    (0x037A, 0x037D, Script::Greek),
    (0x037E, 0x037E, Script::Common),
    (0x037F, 0x037F, Script::Greek),
    (0x0384, 0x0384, Script::Greek),
    (0x0385, 0x0385, Script::Common),
    (0x0386, 0x0386, Script::Greek),
    (0x0387, 0x0387, Script::Common),
    (0x0388, 0x038A, Script::Greek),
    (0x038C, 0x038C, Script::Greek),
    (0x038E, 0x03A1, Script::Greek),
    (0x03A3, 0x03E1, Script::Greek),
    (0x03F0, 0x03FF, Script::Greek),
    (0x0400, 0x0484, Script::Cyrillic),
    (0x0485, 0x0486, Script::Inherited),
    (0x0487, 0x052F, Script::Cyrillic),
    (0x0531, 0x0556, Script::Armenian),
    (0x0558, 0x058F, Script::Armenian),
    (0x0591, 0x05C9, Script::Hebrew),
    (0x05D0, 0x05EA, Script::Hebrew),
    (0x05EF, 0x05F4, Script::Hebrew),
    (0x0600, 0x0604, Script::Arabic),
    (0x0605, 0x0605, Script::Common),
    (0x0606, 0x060B, Script::Arabic),
    (0x060C, 0x060C, Script::Common),
    (0x060D, 0x061A, Script::Arabic),
    (0x061B, 0x061B, Script::Common),
    (0x061C, 0x061E, Script::Arabic),
    (0x061F, 0x061F, Script::Common),
    (0x0620, 0x063F, Script::Arabic),
    (0x0640, 0x0640, Script::Common),
    (0x0641, 0x064A, Script::Arabic),
    (0x064B, 0x0655, Script::Inherited),
    (0x0656, 0x066F, Script::Arabic),
    (0x0670, 0x0670, Script::Inherited),
    (0x0671, 0x06DC, Script::Arabic),
    (0x06DD, 0x06DD, Script::Common),
    (0x06DE, 0x06FF, Script::Arabic),
    (0x0750, 0x077F, Script::Arabic),
    (0x0780, 0x07B1, Script::Thaana),
    (0x0870, 0x0891, Script::Arabic),
    (0x0897, 0x08E1, Script::Arabic),
    (0x08E2, 0x08E2, Script::Common),
    (0x08E3, 0x08FF, Script::Arabic),
    (0x0900, 0x0950, Script::Devanagari),
    (0x0951, 0x0954, Script::Inherited),
    (0x0955, 0x0963, Script::Devanagari),
    (0x0964, 0x0965, Script::Common),
    (0x0966, 0x097F, Script::Devanagari),
    (0x0980, 0x0983, Script::Bengali),
    (0x0985, 0x098C, Script::Bengali),
    (0x098F, 0x0990, Script::Bengali),
    (0x0993, 0x09A8, Script::Bengali),
    (0x09AA, 0x09B0, Script::Bengali),
    (0x09B2, 0x09B2, Script::Bengali),
    (0x09B6, 0x09B9, Script::Bengali),
    (0x09BC, 0x09C4, Script::Bengali),
    (0x09C7, 0x09C8, Script::Bengali),
    (0x09CB, 0x09CE, Script::Bengali),
    (0x09D7, 0x09D7, Script::Bengali),
    (0x09DC, 0x09DD, Script::Bengali),
    (0x09DF, 0x09E3, Script::Bengali),
    (0x09E6, 0x09FE, Script::Bengali),
    (0x0A01, 0x0A03, Script::Gurmukhi),
    (0x0A05, 0x0A0A, Script::Gurmukhi),
    (0x0A0F, 0x0A10, Script::Gurmukhi),
    (0x0A13, 0x0A28, Script::Gurmukhi),
    (0x0A2A, 0x0A30, Script::Gurmukhi),
    (0x0A32, 0x0A33, Script::Gurmukhi),
    (0x0A35, 0x0A36, Script::Gurmukhi),
    (0x0A38, 0x0A39, Script::Gurmukhi),
    (0x0A3C, 0x0A3C, Script::Gurmukhi),
    (0x0A3E, 0x0A42, Script::Gurmukhi),
    (0x0A47, 0x0A48, Script::Gurmukhi),
    (0x0A4B, 0x0A4D, Script::Gurmukhi),
    (0x0A51, 0x0A51, Script::Gurmukhi),
    (0x0A59, 0x0A5C, Script::Gurmukhi),
    (0x0A5E, 0x0A5E, Script::Gurmukhi),
    (0x0A66, 0x0A76, Script::Gurmukhi),
    (0x0A81, 0x0A83, Script::Gujarati),
    (0x0A85, 0x0A8D, Script::Gujarati),
    (0x0A8F, 0x0A91, Script::Gujarati),
    (0x0A93, 0x0AA8, Script::Gujarati),
    (0x0AAA, 0x0AB0, Script::Gujarati),
    (0x0AB2, 0x0AB3, Script::Gujarati),
    (0x0AB5, 0x0AB9, Script::Gujarati),
    (0x0ABC, 0x0AC5, Script::Gujarati),
    (0x0AC7, 0x0AC9, Script::Gujarati),
    (0x0ACB, 0x0ACD, Script::Gujarati),
    (0x0AD0, 0x0AD0, Script::Gujarati),
    (0x0AE0, 0x0AE3, Script::Gujarati),
    (0x0AE6, 0x0AF1, Script::Gujarati),
    (0x0AF9, 0x0AFF, Script::Gujarati),
    (0x0B01, 0x0B03, Script::Oriya),
    (0x0B05, 0x0B0C, Script::Oriya),
    (0x0B0F, 0x0B10, Script::Oriya),
    (0x0B13, 0x0B28, Script::Oriya),
    (0x0B2A, 0x0B30, Script::Oriya),
    (0x0B32, 0x0B33, Script::Oriya),
    (0x0B35, 0x0B39, Script::Oriya),
    (0x0B3C, 0x0B44, Script::Oriya),
    (0x0B47, 0x0B48, Script::Oriya),
    (0x0B4B, 0x0B4D, Script::Oriya),
    (0x0B53, 0x0B57, Script::Oriya),
    (0x0B5C, 0x0B5D, Script::Oriya),
    (0x0B5F, 0x0B63, Script::Oriya),
    (0x0B66, 0x0B77, Script::Oriya),
    (0x0B82, 0x0B83, Script::Tamil),
    (0x0B85, 0x0B8A, Script::Tamil),
    (0x0B8E, 0x0B90, Script::Tamil),
    (0x0B92, 0x0B95, Script::Tamil),
    (0x0B99, 0x0B9A, Script::Tamil),
    (0x0B9C, 0x0B9C, Script::Tamil),
    (0x0B9E, 0x0B9F, Script::Tamil),
    (0x0BA3, 0x0BA4, Script::Tamil),
    (0x0BA8, 0x0BAA, Script::Tamil),
    (0x0BAE, 0x0BB9, Script::Tamil),
    (0x0BBE, 0x0BC2, Script::Tamil),
    (0x0BC6, 0x0BC8, Script::Tamil),
    (0x0BCA, 0x0BCD, Script::Tamil),
    (0x0BD0, 0x0BD0, Script::Tamil),
    (0x0BD7, 0x0BD7, Script::Tamil),
    (0x0BE6, 0x0BFA, Script::Tamil),
    (0x0C00, 0x0C0C, Script::Telugu),
    (0x0C0E, 0x0C10, Script::Telugu),
    (0x0C12, 0x0C28, Script::Telugu),
    (0x0C2A, 0x0C39, Script::Telugu),
    (0x0C3C, 0x0C44, Script::Telugu),
    (0x0C46, 0x0C48, Script::Telugu),
    (0x0C4A, 0x0C4D, Script::Telugu),
    (0x0C55, 0x0C56, Script::Telugu),
    (0x0C58, 0x0C5A, Script::Telugu),
    (0x0C5C, 0x0C5D, Script::Telugu),
    (0x0C60, 0x0C63, Script::Telugu),
    (0x0C66, 0x0C6F, Script::Telugu),
    (0x0C77, 0x0C7F, Script::Telugu),
    (0x0C80, 0x0C8C, Script::Kannada),
    (0x0C8E, 0x0C90, Script::Kannada),
    (0x0C92, 0x0CA8, Script::Kannada),
    (0x0CAA, 0x0CB3, Script::Kannada),
    (0x0CB5, 0x0CB9, Script::Kannada),
    (0x0CBC, 0x0CC4, Script::Kannada),
    (0x0CC6, 0x0CC8, Script::Kannada),
    (0x0CCA, 0x0CCD, Script::Kannada),
    (0x0CD5, 0x0CD6, Script::Kannada),
    (0x0CDC, 0x0CDE, Script::Kannada),
    (0x0CE0, 0x0CE3, Script::Kannada),
    (0x0CE6, 0x0CEF, Script::Kannada),
    (0x0CF1, 0x0CF3, Script::Kannada),
    (0x0D00, 0x0D0C, Script::Malayalam),
    (0x0D0E, 0x0D10, Script::Malayalam),
    (0x0D12, 0x0D44, Script::Malayalam),
    (0x0D46, 0x0D48, Script::Malayalam),
    (0x0D4A, 0x0D4F, Script::Malayalam),
    (0x0D54, 0x0D63, Script::Malayalam),
    (0x0D66, 0x0D7F, Script::Malayalam),
    (0x0D81, 0x0D83, Script::Sinhala),
    (0x0D85, 0x0D96, Script::Sinhala),
    (0x0D9A, 0x0DB1, Script::Sinhala),
    (0x0DB3, 0x0DBB, Script::Sinhala),
    (0x0DBD, 0x0DBD, Script::Sinhala),
    (0x0DC0, 0x0DC6, Script::Sinhala),
    (0x0DCA, 0x0DCA, Script::Sinhala),
    (0x0DCF, 0x0DD4, Script::Sinhala),
    (0x0DD6, 0x0DD6, Script::Sinhala),
    (0x0DD8, 0x0DDF, Script::Sinhala),
    (0x0DE6, 0x0DEF, Script::Sinhala),
    (0x0DF2, 0x0DF4, Script::Sinhala),
    (0x0E01, 0x0E3A, Script::Thai),
    (0x0E3F, 0x0E3F, Script::Common),
    (0x0E40, 0x0E5B, Script::Thai),
    (0x0E81, 0x0E82, Script::Lao),
    (0x0E84, 0x0E84, Script::Lao),
    (0x0E86, 0x0E8A, Script::Lao),
    (0x0E8C, 0x0EA3, Script::Lao),
    (0x0EA5, 0x0EA5, Script::Lao),
    (0x0EA7, 0x0EBD, Script::Lao),
    (0x0EC0, 0x0EC4, Script::Lao),
    (0x0EC6, 0x0EC6, Script::Lao),
    (0x0EC8, 0x0ECE, Script::Lao),
    (0x0ED0, 0x0ED9, Script::Lao),
    (0x0EDC, 0x0EDF, Script::Lao),
    (0x0F00, 0x0F47, Script::Tibetan),
    (0x0F49, 0x0F6C, Script::Tibetan),
    (0x0F71, 0x0F97, Script::Tibetan),
    (0x0F99, 0x0FBC, Script::Tibetan),
    (0x0FBE, 0x0FCC, Script::Tibetan),
    (0x0FCE, 0x0FD4, Script::Tibetan),
    (0x0FD5, 0x0FD8, Script::Common),
    (0x0FD9, 0x0FDA, Script::Tibetan),
    (0x1000, 0x109F, Script::Myanmar),
    (0x10A0, 0x10C5, Script::Georgian),
    (0x10C7, 0x10C7, Script::Georgian),
    (0x10CD, 0x10CD, Script::Georgian),
    (0x10D0, 0x10FA, Script::Georgian),
    (0x10FB, 0x10FB, Script::Common),
    (0x10FC, 0x10FF, Script::Georgian),
    (0x1100, 0x11FF, Script::Hangul),
    (0x1200, 0x1248, Script::Ethiopic),
    (0x124A, 0x124D, Script::Ethiopic),
    (0x1250, 0x1256, Script::Ethiopic),
    (0x1258, 0x1258, Script::Ethiopic),
    (0x125A, 0x125D, Script::Ethiopic),
    (0x1260, 0x1288, Script::Ethiopic),
    (0x128A, 0x128D, Script::Ethiopic),
    (0x1290, 0x12B0, Script::Ethiopic),
    (0x12B2, 0x12B5, Script::Ethiopic),
    (0x12B8, 0x12BE, Script::Ethiopic),
    (0x12C0, 0x12C0, Script::Ethiopic),
    (0x12C2, 0x12C5, Script::Ethiopic),
    (0x12C8, 0x12D6, Script::Ethiopic),
    (0x12D8, 0x1310, Script::Ethiopic),
    (0x1312, 0x1315, Script::Ethiopic),
    (0x1318, 0x135A, Script::Ethiopic),
    (0x135D, 0x137C, Script::Ethiopic),
    (0x1380, 0x1399, Script::Ethiopic),
    (0x16EB, 0x16ED, Script::Common),
    (0x1735, 0x1736, Script::Common),
    (0x1780, 0x17DD, Script::Khmer),
    (0x17E0, 0x17E9, Script::Khmer),
    (0x17F0, 0x17F9, Script::Khmer),
    (0x1802, 0x1803, Script::Common),
    (0x1805, 0x1805, Script::Common),
    (0x19E0, 0x19FF, Script::Khmer),
    (0x1AB0, 0x1AF0, Script::Inherited),
    (0x1C80, 0x1C8A, Script::Cyrillic),
    (0x1C90, 0x1CBA, Script::Georgian),
    (0x1CBD, 0x1CBF, Script::Georgian),
    (0x1CD0, 0x1CD2, Script::Inherited),
    (0x1CD3, 0x1CD3, Script::Common),
    (0x1CD4, 0x1CE0, Script::Inherited),
    (0x1CE1, 0x1CE1, Script::Common),
    (0x1CE2, 0x1CE8, Script::Inherited),
    (0x1CE9, 0x1CEC, Script::Common),
    (0x1CED, 0x1CED, Script::Inherited),
    (0x1CEE, 0x1CF3, Script::Common),
    (0x1CF4, 0x1CF4, Script::Inherited),
    (0x1CF5, 0x1CF7, Script::Common),
    (0x1CF8, 0x1CF9, Script::Inherited),
    (0x1CFA, 0x1CFA, Script::Common),
    (0x1D00, 0x1D25, Script::Latin),
    (0x1D26, 0x1D2A, Script::Greek),
    (0x1D2B, 0x1D2B, Script::Cyrillic),
    (0x1D2C, 0x1D5C, Script::Latin),
    (0x1D5D, 0x1D61, Script::Greek),
    (0x1D62, 0x1D65, Script::Latin),
    (0x1D66, 0x1D6A, Script::Greek),
    (0x1D6B, 0x1D77, Script::Latin),
    (0x1D78, 0x1D78, Script::Cyrillic),
    (0x1D79, 0x1DBE, Script::Latin),
    (0x1DBF, 0x1DBF, Script::Greek),
    (0x1DC0, 0x1DFF, Script::Inherited),
    (0x1E00, 0x1EFF, Script::Latin),
    (0x1F00, 0x1F15, Script::Greek),
    (0x1F18, 0x1F1D, Script::Greek),
    (0x1F20, 0x1F45, Script::Greek),
    (0x1F48, 0x1F4D, Script::Greek),
    (0x1F50, 0x1F57, Script::Greek),
    (0x1F59, 0x1F59, Script::Greek),
    (0x1F5B, 0x1F5B, Script::Greek),
    (0x1F5D, 0x1F5D, Script::Greek),
    (0x1F5F, 0x1F7D, Script::Greek),
    (0x1F80, 0x1FB4, Script::Greek),
    (0x1FB6, 0x1FC4, Script::Greek),
    (0x1FC6, 0x1FD3, Script::Greek),
    (0x1FD6, 0x1FDB, Script::Greek),
    (0x1FDD, 0x1FEF, Script::Greek),
    (0x1FF2, 0x1FF4, Script::Greek),
    (0x1FF6, 0x1FFE, Script::Greek),
    (0x2000, 0x200B, Script::Common),
    (0x200C, 0x200D, Script::Inherited),
    (0x200E, 0x2064, Script::Common),
    (0x2066, 0x2070, Script::Common),
    (0x2071, 0x2071, Script::Latin),
    (0x2074, 0x207E, Script::Common),
    (0x207F, 0x207F, Script::Latin),
    (0x2080, 0x208F, Script::Common),
    (0x2090, 0x209F, Script::Latin),
    (0x20A0, 0x20C4, Script::Common),
    (0x20D0, 0x20F0, Script::Inherited),
    (0x2100, 0x2125, Script::Common),
    (0x2126, 0x2126, Script::Greek),
    (0x2127, 0x2129, Script::Common),
    (0x212A, 0x212B, Script::Latin),
    (0x212C, 0x2131, Script::Common),
    (0x2132, 0x2132, Script::Latin),
    (0x2133, 0x214D, Script::Common),
    (0x214E, 0x214E, Script::Latin),
    (0x214F, 0x215F, Script::Common),
    (0x2160, 0x2188, Script::Latin),
    (0x2189, 0x218B, Script::Common),
    (0x2190, 0x2429, Script::Common),
    (0x2440, 0x244A, Script::Common),
    (0x2460, 0x27FF, Script::Common),
    (0x2900, 0x2B73, Script::Common),
    (0x2B76, 0x2BFF, Script::Common),
    (0x2C60, 0x2C7F, Script::Latin),
    (0x2D00, 0x2D25, Script::Georgian),
    (0x2D27, 0x2D27, Script::Georgian),
    (0x2D2D, 0x2D2D, Script::Georgian),
    (0x2D80, 0x2D96, Script::Ethiopic),
    (0x2DA0, 0x2DA6, Script::Ethiopic),
    (0x2DA8, 0x2DAE, Script::Ethiopic),
    (0x2DB0, 0x2DB6, Script::Ethiopic),
    (0x2DB8, 0x2DBE, Script::Ethiopic),
    (0x2DC0, 0x2DC6, Script::Ethiopic),
    (0x2DC8, 0x2DCE, Script::Ethiopic),
    (0x2DD0, 0x2DD6, Script::Ethiopic),
    (0x2DD8, 0x2DDE, Script::Ethiopic),
    (0x2DE0, 0x2DFF, Script::Cyrillic),
    (0x2E00, 0x2E5D, Script::Common),
    (0x2E60, 0x2E63, Script::Common),
    (0x2E80, 0x2E99, Script::Han),
    (0x2E9B, 0x2EF3, Script::Han),
    (0x2F00, 0x2FD5, Script::Han),
    (0x2FF0, 0x3004, Script::Common),
    (0x3005, 0x3005, Script::Han),
    (0x3006, 0x3006, Script::Common),
    (0x3007, 0x3007, Script::Han),
    (0x3008, 0x3020, Script::Common),
    (0x3021, 0x3029, Script::Han),
    (0x302A, 0x302D, Script::Inherited),
    (0x302E, 0x302F, Script::Hangul),
    (0x3030, 0x3037, Script::Common),
    (0x3038, 0x303B, Script::Han),
    (0x303C, 0x303F, Script::Common),
    (0x3041, 0x3096, Script::Hiragana),
    (0x3099, 0x309A, Script::Inherited),
    (0x309B, 0x309C, Script::Common),
    (0x309D, 0x309F, Script::Hiragana),
    (0x30A0, 0x30A0, Script::Common),
    (0x30A1, 0x30FA, Script::Katakana),
    (0x30FB, 0x30FC, Script::Common),
    (0x30FD, 0x30FF, Script::Katakana),
    (0x3131, 0x318E, Script::Hangul),
    (0x3190, 0x319F, Script::Common),
    (0x31C0, 0x31E5, Script::Common),
    (0x31EF, 0x31EF, Script::Common),
    (0x31F0, 0x31FF, Script::Katakana),
    (0x3200, 0x321E, Script::Hangul),
    (0x3220, 0x325F, Script::Common),
    (0x3260, 0x327E, Script::Hangul),
    (0x327F, 0x32CF, Script::Common),
    (0x32D0, 0x32FE, Script::Katakana),
    (0x32FF, 0x32FF, Script::Common),
    (0x3300, 0x3357, Script::Katakana),
    (0x3358, 0x33FF, Script::Common),
    (0x3400, 0x4DBF, Script::Han),
    (0x4DC0, 0x4DFF, Script::Common),
    (0x4E00, 0x9FFF, Script::Han),
    (0xA640, 0xA69F, Script::Cyrillic),
    (0xA700, 0xA721, Script::Common),
    (0xA722, 0xA787, Script::Latin),
    (0xA788, 0xA78A, Script::Common),
    (0xA78B, 0xA7DD, Script::Latin),
    (0xA7E2, 0xA7E2, Script::Latin),
    (0xA7F1, 0xA7FF, Script::Latin),
    (0xA830, 0xA839, Script::Common),
    (0xA8E0, 0xA8FF, Script::Devanagari),
    (0xA92E, 0xA92E, Script::Common),
    (0xA960, 0xA97C, Script::Hangul),
    (0xA9CF, 0xA9CF, Script::Common),
    (0xA9E0, 0xA9FE, Script::Myanmar),
    (0xAA60, 0xAA7F, Script::Myanmar),
    (0xAB01, 0xAB06, Script::Ethiopic),
    (0xAB09, 0xAB0E, Script::Ethiopic),
    (0xAB11, 0xAB16, Script::Ethiopic),
    (0xAB20, 0xAB26, Script::Ethiopic),
    (0xAB28, 0xAB2E, Script::Ethiopic),
    (0xAB30, 0xAB5A, Script::Latin),
    (0xAB5B, 0xAB5B, Script::Common),
    (0xAB5C, 0xAB64, Script::Latin),
    (0xAB65, 0xAB65, Script::Greek),
    (0xAB66, 0xAB69, Script::Latin),
    (0xAB6A, 0xAB6B, Script::Common),
    (0xAB6C, 0xAB6D, Script::Latin),
    (0xAC00, 0xD7A3, Script::Hangul),
    (0xD7B0, 0xD7C6, Script::Hangul),
    (0xD7CB, 0xD7FB, Script::Hangul),
    (0xF900, 0xFA6D, Script::Han),
    (0xFA70, 0xFAD9, Script::Han),
    (0xFB00, 0xFB06, Script::Latin),
    (0xFB13, 0xFB17, Script::Armenian),
    (0xFB1D, 0xFB36, Script::Hebrew),
    (0xFB38, 0xFB3C, Script::Hebrew),
    (0xFB3E, 0xFB3E, Script::Hebrew),
    (0xFB40, 0xFB41, Script::Hebrew),
    (0xFB43, 0xFB44, Script::Hebrew),
    (0xFB46, 0xFB4F, Script::Hebrew),
    (0xFB50, 0xFD3D, Script::Arabic),
    (0xFD3E, 0xFD3F, Script::Common),
    (0xFD40, 0xFDCF, Script::Arabic),
    (0xFDF0, 0xFDFF, Script::Arabic),
    (0xFE00, 0xFE0F, Script::Inherited),
    (0xFE10, 0xFE19, Script::Common),
    (0xFE20, 0xFE2D, Script::Inherited),
    (0xFE2E, 0xFE2F, Script::Cyrillic),
    (0xFE30, 0xFE52, Script::Common),
    (0xFE54, 0xFE66, Script::Common),
    (0xFE68, 0xFE6B, Script::Common),
    (0xFE70, 0xFE74, Script::Arabic),
    (0xFE76, 0xFEFC, Script::Arabic),
    (0xFEFF, 0xFEFF, Script::Common),
    (0xFF01, 0xFF20, Script::Common),
    (0xFF21, 0xFF3A, Script::Latin),
    (0xFF3B, 0xFF40, Script::Common),
    (0xFF41, 0xFF5A, Script::Latin),
    (0xFF5B, 0xFF65, Script::Common),
    (0xFF66, 0xFF6F, Script::Katakana),
    (0xFF70, 0xFF70, Script::Common),
    (0xFF71, 0xFF9D, Script::Katakana),
    (0xFF9E, 0xFF9F, Script::Common),
    (0xFFA0, 0xFFBE, Script::Hangul),
    (0xFFC2, 0xFFC7, Script::Hangul),
    (0xFFCA, 0xFFCF, Script::Hangul),
    (0xFFD2, 0xFFD7, Script::Hangul),
    (0xFFDA, 0xFFDC, Script::Hangul),
    (0xFFE0, 0xFFE6, Script::Common),
    (0xFFE8, 0xFFEE, Script::Common),
    (0xFFF9, 0xFFFD, Script::Common),
    (0x10100, 0x10102, Script::Common),
    (0x10107, 0x10133, Script::Common),
    (0x10137, 0x1013F, Script::Common),
    (0x10140, 0x1018E, Script::Greek),
    (0x10190, 0x1019C, Script::Common),
    (0x101A0, 0x101A0, Script::Greek),
    (0x101D0, 0x101FC, Script::Common),
    (0x101FD, 0x101FD, Script::Inherited),
    (0x102E0, 0x102E0, Script::Inherited),
    (0x102E1, 0x102FB, Script::Common),
    (0x10780, 0x10785, Script::Latin),
    (0x10787, 0x107B0, Script::Latin),
    (0x107B2, 0x107BF, Script::Latin),
    (0x10E60, 0x10E7E, Script::Arabic),
    (0x10EC2, 0x10EC7, Script::Arabic),
    (0x10EC9, 0x10EEE, Script::Arabic),
    (0x10EF0, 0x10EFF, Script::Arabic),
    (0x111E1, 0x111F4, Script::Sinhala),
    (0x1133B, 0x1133B, Script::Inherited),
    (0x116D0, 0x116E3, Script::Myanmar),
    (0x11B00, 0x11B0A, Script::Devanagari),
    (0x11DF0, 0x11DF1, Script::Bengali),
    (0x11FC0, 0x11FF1, Script::Tamil),
    (0x11FFF, 0x11FFF, Script::Tamil),
    (0x16FE2, 0x16FE3, Script::Han),
    (0x16FF0, 0x16FF6, Script::Han),
    (0x1AFF0, 0x1AFF3, Script::Katakana),
    (0x1AFF5, 0x1AFFB, Script::Katakana),
    (0x1AFFD, 0x1AFFE, Script::Katakana),
    (0x1B000, 0x1B000, Script::Katakana),
    (0x1B001, 0x1B11F, Script::Hiragana),
    (0x1B120, 0x1B122, Script::Katakana),
    (0x1B123, 0x1B123, Script::Hiragana),
    (0x1B124, 0x1B128, Script::Katakana),
    (0x1B132, 0x1B132, Script::Hiragana),
    (0x1B150, 0x1B152, Script::Hiragana),
    (0x1B155, 0x1B155, Script::Katakana),
    (0x1B164, 0x1B168, Script::Katakana),
    (0x1BCA0, 0x1BCA3, Script::Common),
    (0x1CC00, 0x1CCFC, Script::Common),
    (0x1CD00, 0x1CEB3, Script::Common),
    (0x1CEBA, 0x1CED0, Script::Common),
    (0x1CED2, 0x1CED4, Script::Common),
    (0x1CEDD, 0x1CEFD, Script::Common),
    (0x1CF00, 0x1CF2D, Script::Inherited),
    (0x1CF30, 0x1CF46, Script::Inherited),
    (0x1CF50, 0x1CFC3, Script::Common),
    (0x1D000, 0x1D0F5, Script::Common),
    (0x1D100, 0x1D126, Script::Common),
    (0x1D127, 0x1D128, Script::Inherited),
    (0x1D129, 0x1D166, Script::Common),
    (0x1D167, 0x1D169, Script::Inherited),
    (0x1D16A, 0x1D17A, Script::Common),
    (0x1D17B, 0x1D182, Script::Inherited),
    (0x1D183, 0x1D184, Script::Common),
    (0x1D185, 0x1D18B, Script::Inherited),
    (0x1D18C, 0x1D1A9, Script::Common),
    (0x1D1AA, 0x1D1AD, Script::Inherited),
    (0x1D1AE, 0x1D1FF, Script::Common),
    (0x1D200, 0x1D245, Script::Greek),
    (0x1D250, 0x1D25A, Script::Common),
    (0x1D25B, 0x1D25C, Script::Inherited),
    (0x1D25D, 0x1D281, Script::Common),
    (0x1D2C0, 0x1D2D3, Script::Common),
    (0x1D2E0, 0x1D2F3, Script::Common),
    (0x1D300, 0x1D356, Script::Common),
    (0x1D360, 0x1D378, Script::Common),
    (0x1D400, 0x1D454, Script::Common),
    (0x1D456, 0x1D49C, Script::Common),
    (0x1D49E, 0x1D49F, Script::Common),
    (0x1D4A2, 0x1D4A2, Script::Common),
    (0x1D4A5, 0x1D4A6, Script::Common),
    (0x1D4A9, 0x1D4AC, Script::Common),
    (0x1D4AE, 0x1D4B9, Script::Common),
    (0x1D4BB, 0x1D4BB, Script::Common),
    (0x1D4BD, 0x1D4C3, Script::Common),
    (0x1D4C5, 0x1D505, Script::Common),
    (0x1D507, 0x1D50A, Script::Common),
    (0x1D50D, 0x1D514, Script::Common),
    (0x1D516, 0x1D51C, Script::Common),
    (0x1D51E, 0x1D539, Script::Common),
    (0x1D53B, 0x1D53E, Script::Common),
    (0x1D540, 0x1D544, Script::Common),
    (0x1D546, 0x1D546, Script::Common),
    (0x1D54A, 0x1D550, Script::Common),
    (0x1D552, 0x1D6A6, Script::Common),
    (0x1D6A8, 0x1D7CB, Script::Common),
    (0x1D7CE, 0x1D7FF, Script::Common),
    (0x1DB00, 0x1DB1C, Script::Common),
    (0x1DF00, 0x1DF81, Script::Latin),
    (0x1DF90, 0x1DF96, Script::Latin),
    (0x1DFCD, 0x1DFF2, Script::Latin),
    (0x1DFF3, 0x1DFF4, Script::Greek),
    (0x1DFF5, 0x1DFFF, Script::Latin),
    (0x1E030, 0x1E06D, Script::Cyrillic),
    (0x1E08F, 0x1E08F, Script::Cyrillic),
    (0x1E7E0, 0x1E7E6, Script::Ethiopic),
    (0x1E7E8, 0x1E7EB, Script::Ethiopic),
    (0x1E7ED, 0x1E7EE, Script::Ethiopic),
    (0x1E7F0, 0x1E7FE, Script::Ethiopic),
    (0x1EC71, 0x1ECB4, Script::Common),
    (0x1ED01, 0x1ED3D, Script::Common),
    (0x1EE00, 0x1EE03, Script::Arabic),
    (0x1EE05, 0x1EE1F, Script::Arabic),
    (0x1EE21, 0x1EE22, Script::Arabic),
    (0x1EE24, 0x1EE24, Script::Arabic),
    (0x1EE27, 0x1EE27, Script::Arabic),
    (0x1EE29, 0x1EE32, Script::Arabic),
    (0x1EE34, 0x1EE37, Script::Arabic),
    (0x1EE39, 0x1EE39, Script::Arabic),
    (0x1EE3B, 0x1EE3B, Script::Arabic),
    (0x1EE42, 0x1EE42, Script::Arabic),
    (0x1EE47, 0x1EE47, Script::Arabic),
    (0x1EE49, 0x1EE49, Script::Arabic),
    (0x1EE4B, 0x1EE4B, Script::Arabic),
    (0x1EE4D, 0x1EE4F, Script::Arabic),
    (0x1EE51, 0x1EE52, Script::Arabic),
    (0x1EE54, 0x1EE54, Script::Arabic),
    (0x1EE57, 0x1EE57, Script::Arabic),
    (0x1EE59, 0x1EE59, Script::Arabic),
    (0x1EE5B, 0x1EE5B, Script::Arabic),
    (0x1EE5D, 0x1EE5D, Script::Arabic),
    (0x1EE5F, 0x1EE5F, Script::Arabic),
    (0x1EE61, 0x1EE62, Script::Arabic),
    (0x1EE64, 0x1EE64, Script::Arabic),
    (0x1EE67, 0x1EE6A, Script::Arabic),
    (0x1EE6C, 0x1EE72, Script::Arabic),
    (0x1EE74, 0x1EE77, Script::Arabic),
    (0x1EE79, 0x1EE7C, Script::Arabic),
    (0x1EE7E, 0x1EE7E, Script::Arabic),
    (0x1EE80, 0x1EE89, Script::Arabic),
    (0x1EE8B, 0x1EE9B, Script::Arabic),
    (0x1EEA1, 0x1EEA3, Script::Arabic),
    (0x1EEA5, 0x1EEA9, Script::Arabic),
    (0x1EEAB, 0x1EEBB, Script::Arabic),
    (0x1EEF0, 0x1EEF1, Script::Arabic),
    (0x1F000, 0x1F02B, Script::Common),
    (0x1F030, 0x1F093, Script::Common),
    (0x1F0A0, 0x1F0AE, Script::Common),
    (0x1F0B1, 0x1F0BF, Script::Common),
    (0x1F0C1, 0x1F0CF, Script::Common),
    (0x1F0D1, 0x1F0F5, Script::Common),
    (0x1F100, 0x1F1AE, Script::Common),
    (0x1F1E6, 0x1F1FF, Script::Common),
    (0x1F200, 0x1F200, Script::Hiragana),
    (0x1F201, 0x1F202, Script::Common),
    (0x1F210, 0x1F23B, Script::Common),
    (0x1F240, 0x1F248, Script::Common),
    (0x1F250, 0x1F251, Script::Common),
    (0x1F260, 0x1F265, Script::Common),
    (0x1F300, 0x1F6D9, Script::Common),
    (0x1F6DC, 0x1F6EC, Script::Common),
    (0x1F6F0, 0x1F6FC, Script::Common),
    (0x1F700, 0x1F7DB, Script::Common),
    (0x1F7E0, 0x1F7EB, Script::Common),
    (0x1F7F0, 0x1F80B, Script::Common),
    (0x1F810, 0x1F847, Script::Common),
    (0x1F850, 0x1F859, Script::Common),
    (0x1F860, 0x1F887, Script::Common),
    (0x1F890, 0x1F8AD, Script::Common),
    (0x1F8B0, 0x1F8BB, Script::Common),
    (0x1F8C0, 0x1F8C1, Script::Common),
    (0x1F8D0, 0x1F8D8, Script::Common),
    (0x1F900, 0x1FA57, Script::Common),
    (0x1FA60, 0x1FA6D, Script::Common),
    (0x1FA70, 0x1FA7C, Script::Common),
    (0x1FA80, 0x1FAC6, Script::Common),
    (0x1FAC8, 0x1FAC8, Script::Common),
    (0x1FACC, 0x1FADD, Script::Common),
    (0x1FADF, 0x1FAEB, Script::Common),
    (0x1FAEF, 0x1FAFA, Script::Common),
    (0x1FB00, 0x1FB92, Script::Common),
    (0x1FB94, 0x1FBFA, Script::Common),
    (0x20000, 0x2A6DF, Script::Han),
    (0x2A700, 0x2B81E, Script::Han),
    (0x2B820, 0x2CEAD, Script::Han),
    (0x2CEB0, 0x2EBE0, Script::Han),
    (0x2EBF0, 0x2EE5D, Script::Han),
    (0x2F800, 0x2FA1D, Script::Han),
    (0x30000, 0x3134A, Script::Han),
    (0x31350, 0x33479, Script::Han),
    (0xE0001, 0xE0001, Script::Common),
    (0xE0020, 0xE007F, Script::Common),
    (0xE0100, 0xE01EF, Script::Inherited),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16_bytes(c: char, big_endian: bool) -> Vec<u8> {
        let mut units = [0u16; 2];
        c.encode_utf16(&mut units)
            .iter()
            .flat_map(|unit| {
                if big_endian {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect()
    }

    #[test]
    fn every_code_point_round_trips_through_the_utf16_and_utf32_validators() {
        for value in 0..=0x10_ffffu32 {
            match char::from_u32(value) {
                Some(c) => {
                    for big_endian in [false, true] {
                        let bytes = utf16_bytes(c, big_endian);
                        assert_eq!(
                            decode_utf16(&bytes, 0, big_endian),
                            Ok((c, c.len_utf16() * 2)),
                            "UTF-16 U+{value:04X}"
                        );
                        let wide = if big_endian {
                            value.to_be_bytes()
                        } else {
                            value.to_le_bytes()
                        };
                        assert_eq!(
                            decode_utf32(&wide, 0, big_endian),
                            Ok((c, 4)),
                            "UTF-32 U+{value:04X}"
                        );
                    }
                }
                None => {
                    // Surrogates: refused as UTF-32 and unpaired as UTF-16.
                    assert_eq!(
                        decode_utf32(&value.to_le_bytes(), 0, false),
                        Err(DecodeError::Surrogate)
                    );
                    assert_eq!(
                        decode_utf32(&value.to_be_bytes(), 0, true),
                        Err(DecodeError::Surrogate)
                    );
                    let unit = value as u16;
                    let lone = unit.to_le_bytes();
                    let expected = if unit < 0xdc00 {
                        DecodeError::Truncated
                    } else {
                        DecodeError::UnpairedSurrogate
                    };
                    assert_eq!(decode_utf16(&lone, 0, false), Err(expected));
                    let mut followed = lone.to_vec();
                    followed.extend_from_slice(&0x0041u16.to_le_bytes());
                    assert_eq!(
                        decode_utf16(&followed, 0, false),
                        Err(DecodeError::UnpairedSurrogate),
                        "U+{value:04X} then 'A'"
                    );
                }
            }
        }
        for value in [0x11_0000u32, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
            assert_eq!(
                decode_utf32(&value.to_le_bytes(), 0, false),
                Err(DecodeError::OutOfRange)
            );
        }
        // A full sweep of surrogate pairs against the standard library.
        for high in 0xd800u16..=0xdbff {
            for low in (0xdc00u16..=0xdfff).step_by(7) {
                let bytes = [high.to_be_bytes(), low.to_be_bytes()].concat();
                let expected = char::decode_utf16([high, low]).next().unwrap().unwrap();
                assert_eq!(decode_utf16(&bytes, 0, true), Ok((expected, 4)));
            }
        }
        // A low surrogate first, or two high surrogates, is unpaired.
        assert_eq!(
            decode_utf16(&[0x00, 0xdc, 0x00, 0xd8], 0, false),
            Err(DecodeError::UnpairedSurrogate)
        );
        assert_eq!(
            decode_utf16(&[0x00, 0xd8, 0x00, 0xd8], 0, false),
            Err(DecodeError::UnpairedSurrogate)
        );
        assert_eq!(decode_utf16(&[0x41], 0, false), Err(DecodeError::Truncated));
        assert_eq!(
            decode_utf32(&[0x41, 0, 0], 0, false),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            decode_utf16(&[0x41, 0x00], 2, false),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            decode_utf32(&[0x41, 0, 0, 0], usize::MAX, false),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn every_code_point_round_trips_through_the_utf8_validator() {
        let mut buffer = [0u8; 4];
        for value in 0..=0x10_ffffu32 {
            if let Some(c) = char::from_u32(value) {
                let encoded = c.encode_utf8(&mut buffer);
                assert_eq!(decode_utf8(encoded.as_bytes(), 0), Ok((c, c.len_utf8())));
            }
        }
    }

    #[test]
    fn utf8_acceptance_matches_the_standard_library_on_short_sequences() {
        let check = |bytes: &[u8]| {
            let ours = decode_utf8(bytes, 0)
                .ok()
                .filter(|&(_, len)| len == bytes.len());
            let theirs = std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| {
                    let mut chars = text.chars();
                    let c = chars.next()?;
                    chars.next().is_none().then_some(c)
                })
                .map(|c| (c, bytes.len()));
            assert_eq!(ours, theirs, "{bytes:02x?}");
        };
        for first in 0..=255u8 {
            for second in 0..=255u8 {
                check(&[first, second]);
            }
        }
        for first in 0xe0..=0xefu8 {
            for second in 0..=255u8 {
                for third in [0x00, 0x7f, 0x80, 0x9f, 0xa0, 0xbf, 0xc0, 0xff] {
                    check(&[first, second, third]);
                }
            }
        }
        for first in 0xf0..=0xf7u8 {
            for second in 0..=255u8 {
                for tail in [0x80, 0xbf, 0x7f] {
                    check(&[first, second, tail, 0x80]);
                    check(&[first, second, 0x80, tail]);
                }
            }
        }
    }

    #[test]
    fn utf8_errors_name_the_rule() {
        let cases: &[(&[u8], DecodeError)] = &[
            (&[0xc0, 0x80], DecodeError::Overlong),
            (&[0xc1, 0xbf], DecodeError::Overlong),
            (&[0xe0, 0x80, 0x80], DecodeError::Overlong),
            (&[0xe0, 0x9f, 0xbf], DecodeError::Overlong),
            (&[0xf0, 0x80, 0x80, 0x80], DecodeError::Overlong),
            (&[0xf0, 0x8f, 0xbf, 0xbf], DecodeError::Overlong),
            (&[0xed, 0xa0, 0x80], DecodeError::Surrogate),
            (&[0xed, 0xbf, 0xbf], DecodeError::Surrogate),
            (&[0xf4, 0x90, 0x80, 0x80], DecodeError::OutOfRange),
            (&[0xf5, 0x80, 0x80, 0x80], DecodeError::OutOfRange),
            (&[0xf8, 0x88, 0x80, 0x80, 0x80], DecodeError::InvalidLead),
            (&[0xff], DecodeError::InvalidLead),
            (&[0x80], DecodeError::InvalidLead),
            (&[0xbf], DecodeError::InvalidLead),
            (&[0xe4, 0xb8], DecodeError::Truncated),
            (&[0xf0, 0x9f, 0x98], DecodeError::Truncated),
            (&[0xc3], DecodeError::Truncated),
            (&[0xc3, 0x41], DecodeError::InvalidContinuation),
            (&[0xe4, 0xb8, 0x41], DecodeError::InvalidContinuation),
            (&[0xe4, 0x41, 0x80], DecodeError::InvalidContinuation),
            (&[0xed, 0x41, 0x80], DecodeError::InvalidContinuation),
        ];
        for &(bytes, expected) in cases {
            assert_eq!(decode_utf8(bytes, 0), Err(expected), "{bytes:02x?}");
        }
        assert_eq!(decode_utf8(&[0xed, 0x9f, 0xbf], 0), Ok(('\u{d7ff}', 3)));
        assert_eq!(
            decode_utf8(&[0xf4, 0x8f, 0xbf, 0xbf], 0),
            Ok(('\u{10ffff}', 4))
        );
        assert_eq!(decode_utf8(b"", 0), Err(DecodeError::Truncated));
    }

    #[test]
    fn the_script_table_is_sorted_disjoint_and_merged() {
        let mut previous: Option<(u32, u32, Script)> = None;
        for &(start, end, script) in SCRIPT_TABLE {
            assert!(start <= end && end <= 0x10_ffff, "{start:#x}..{end:#x}");
            if let Some((_, previous_end, previous_script)) = previous {
                assert!(start > previous_end, "{start:#x} overlaps");
                assert!(
                    !(start == previous_end + 1 && script == previous_script),
                    "{start:#x} should merge"
                );
            }
            previous = Some((start, end, script));
        }
        assert_eq!(SCRIPT_TABLE.len(), 628);
    }

    #[test]
    fn the_ascii_fast_path_agrees_with_the_table() {
        for value in 0..0x80u8 {
            let c = char::from(value);
            assert_eq!(script(c), table_script(c), "U+{value:04X}");
        }
    }

    #[test]
    fn non_text_code_points_never_classify() {
        for value in 0..=0x10_ffffu32 {
            let Some(c) = char::from_u32(value) else {
                continue;
            };
            let control = matches!(value, 0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f | 0x7f..=0x9f);
            let private = matches!(value, 0xe000..=0xf8ff | 0xf_0000..);
            let noncharacter = matches!(value, 0xfdd0..=0xfdef) || value & 0xfffe == 0xfffe;
            if control || private || noncharacter {
                assert_eq!(script(c), None, "U+{value:04X}");
            }
        }
    }

    #[test]
    fn scripts_match_unicode_on_spot_checks() {
        let cases = [
            ('\t', Some(Script::Common)),
            ('\n', Some(Script::Common)),
            ('\r', Some(Script::Common)),
            ('\u{7}', None),
            ('\u{85}', None),
            (' ', Some(Script::Common)),
            ('1', Some(Script::Common)),
            ('A', Some(Script::Latin)),
            ('z', Some(Script::Latin)),
            ('\u{d7}', Some(Script::Common)),
            ('\u{e9}', Some(Script::Latin)),
            ('\u{301}', Some(Script::Inherited)),
            ('\u{3a9}', Some(Script::Greek)),
            ('\u{416}', Some(Script::Cyrillic)),
            ('\u{5d0}', Some(Script::Hebrew)),
            ('\u{627}', Some(Script::Arabic)),
            ('\u{60c}', Some(Script::Common)),
            ('\u{915}', Some(Script::Devanagari)),
            ('\u{e01}', Some(Script::Thai)),
            ('\u{10d0}', Some(Script::Georgian)),
            ('\u{3042}', Some(Script::Hiragana)),
            ('\u{30a2}', Some(Script::Katakana)),
            ('\u{30fc}', Some(Script::Common)),
            ('\u{4e2d}', Some(Script::Han)),
            ('\u{3400}', Some(Script::Han)),
            ('\u{20000}', Some(Script::Han)),
            ('\u{ac00}', Some(Script::Hangul)),
            ('\u{d7a3}', Some(Script::Hangul)),
            ('\u{3105}', None),
            ('\u{a000}', None),
            ('\u{16a0}', None),
            ('\u{200b}', Some(Script::Common)),
            ('\u{202e}', Some(Script::Common)),
            ('\u{feff}', Some(Script::Common)),
            ('\u{fffd}', Some(Script::Common)),
            ('\u{1f600}', Some(Script::Common)),
            ('\u{e000}', None),
            ('\u{fdd0}', None),
            ('\u{ffff}', None),
            ('\u{10ffff}', None),
        ];
        for (c, expected) in cases {
            assert_eq!(script(c), expected, "U+{:04X}", u32::from(c));
        }
    }

    #[test]
    fn writing_systems_group_japanese_and_korean_and_keep_other_scripts_apart() {
        let joins = |a: Script, b: Script| a.systems() & b.systems() != 0;
        assert!(joins(Script::Han, Script::Hiragana));
        assert!(joins(Script::Katakana, Script::Hiragana));
        assert!(joins(Script::Han, Script::Han));
        assert!(joins(Script::Han, Script::Hangul));
        assert!(joins(Script::Common, Script::Cyrillic));
        assert!(joins(Script::Inherited, Script::Han));
        assert!(!joins(Script::Latin, Script::Cyrillic));
        assert!(!joins(Script::Latin, Script::Han));
        assert!(!joins(Script::Hiragana, Script::Hangul));
        assert!(!joins(Script::Katakana, Script::Hangul));
        // A run's mask is the intersection so far: Han then kana is Japanese,
        // and Hangul can no longer join.
        let japanese = Script::Han.systems() & Script::Hiragana.systems();
        assert_eq!(japanese & Script::Hangul.systems(), 0);
        assert_eq!(japanese & Script::Latin.systems(), 0);
        let korean = Script::Han.systems() & Script::Hangul.systems();
        assert_eq!(korean & Script::Katakana.systems(), 0);
        assert_ne!(korean & Script::Han.systems(), 0);
        assert!(Script::Han.is_cjk() && Script::Hangul.is_cjk() && Script::Katakana.is_cjk());
        assert!(!Script::Thai.is_cjk());
    }

    #[test]
    fn cp1252_follows_the_windows_table() {
        assert_eq!(decode_cp1252(0x41), Some('A'));
        assert_eq!(decode_cp1252(0x80), Some('\u{20ac}'));
        assert_eq!(decode_cp1252(0x9f), Some('\u{178}'));
        assert_eq!(decode_cp1252(0xe9), Some('\u{e9}'));
        for undefined in [0x81, 0x8d, 0x8f, 0x90, 0x9d] {
            assert_eq!(decode_cp1252(undefined), None);
        }
        let defined = (0x80..=0x9fu8)
            .filter(|&byte| decode_cp1252(byte).is_some())
            .count();
        assert_eq!(defined, 27);
        let text = decode_exact(Encoding::CodePage(1252), b"caf\xe9 \x80 5", 16).unwrap();
        assert_eq!(text.text, "caf\u{e9} \u{20ac} 5");
        assert_eq!(
            decode_exact(Encoding::CodePage(1252), b"a\x81b", 16),
            Err(TextError::Malformed {
                offset: 1,
                error: DecodeError::UndefinedByte
            })
        );
        assert_eq!(
            decode_exact(Encoding::CodePage(932), b"abc", 16),
            Err(TextError::UnsupportedCodePage(932))
        );
        assert_eq!(
            decode_exact(Encoding::CodePage(65001), "Жук".as_bytes(), 16)
                .unwrap()
                .text,
            "Жук"
        );
    }

    #[test]
    fn exact_decoding_handles_boms_limits_and_rejections() {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend("Привет".encode_utf16().flat_map(u16::to_le_bytes));
        let text = decode_exact(Encoding::Utf16Le, &bytes, 3).unwrap();
        assert_eq!(
            text,
            Text {
                text: "При".into(),
                units: 6,
                truncated: true,
                bom: true
            }
        );
        // The same bytes read big-endian start with U+FFFE, a noncharacter.
        assert!(matches!(
            decode_exact(Encoding::Utf16Be, &bytes, 16),
            Err(TextError::NotText {
                offset: 0,
                code_point: 0xfffe
            })
        ));
        assert_eq!(
            decode_exact(Encoding::Utf8, b"ab\xef\xbb\xbfcd", 16),
            Err(TextError::NotText {
                offset: 2,
                code_point: 0xfeff
            })
        );
        assert_eq!(
            decode_exact(Encoding::Utf8, b"ab\x01", 16),
            Err(TextError::NotText {
                offset: 2,
                code_point: 1
            })
        );
        assert_eq!(
            decode_exact(Encoding::Utf32Be, &[0, 0, 0, 0x41, 0, 0], 16),
            Err(TextError::Malformed {
                offset: 4,
                error: DecodeError::Truncated
            })
        );
        assert_eq!(
            decode_exact(Encoding::Ascii, b"ok\xc3\xa9", 16),
            Err(TextError::Malformed {
                offset: 2,
                error: DecodeError::InvalidLead
            })
        );
        let mixed = decode_exact(Encoding::Utf8, "Файл not found".as_bytes(), 64).unwrap();
        assert_eq!(mixed.text, "Файл not found");
        assert!(!mixed.truncated && !mixed.bom);
    }
}
