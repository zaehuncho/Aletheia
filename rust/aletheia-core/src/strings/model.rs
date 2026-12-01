//! Report model of `aletheia.strings` v1 (suite plan T18 §4.2).
//!
//! One [`StringItem`] per recovered string, whatever its form: a literal, a
//! length-prefixed or slice string, a CLR `#US` entry, a resource string, a
//! stack or `std::string` buffer, transformed bytes, or decoder output. Each
//! item carries its bytes, references, form-specific provenance, and one C4
//! [`Claim`]. The model reuses only [`Span`] and [`References`]; every other
//! type here is T18's own, so nothing waits on another track.
//!
//! Determinism: [`Report::new`] and [`Report::sort`] order items by (file
//! offset, or call-site RVA for items without file bytes; form; encoding),
//! then by id and text, so the same items always serialize to the same bytes.
//! Collections are vectors kept in a defined order; nothing uses an unordered
//! map. An unknown `schema` is refused. Schema v1 grows only through new
//! fields marked `serde(default)`, so unknown fields are accepted.
//!
//! Form-specific field names follow §4.2 except where a name would collide
//! with the `kind` tag of [`Form`]: `LengthPrefixed { kind }` is
//! `LengthPrefixed { prefix }`, and `Resource { kind, .. }` is
//! `Resource { table, .. }`.

use crate::pe::metadata::Span;
use crate::triage::References;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;

/// Value of [`Report::schema`].
pub const SCHEMA: &str = "aletheia.strings/1";
/// The only report version this build writes and reads.
pub const SCHEMA_VERSION: u32 = 1;
/// Most items in one report (§4.10).
pub const MAX_ITEMS: usize = 65_536;
/// Most code points stored in [`StringItem::text`] (§4.10). Longer strings
/// are truncated and flagged; [`StringItem::units`] keeps the full count.
pub const MAX_TEXT_UNITS: usize = 4_096;
/// Code points in a preview (§4.10).
pub const PREVIEW_UNITS: usize = 256;
/// Largest serialized report [`Report::from_json`] accepts, checked before
/// parsing.
pub const MAX_REPORT_BYTES: usize = 512 * 1024 * 1024;
/// Hex digits in a [`StringId`].
pub const ID_HEX_DIGITS: usize = 16;

/// Text encoding of a string's bytes. The derived order (declaration order,
/// then code page number) is the encoding order used for sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    /// A Windows code page, used by message tables (§4.3).
    CodePage(u16),
}

impl Encoding {
    /// The encodings the region scanner reads, in encoding order.
    pub const SCANNED: [Self; 6] = [
        Self::Ascii,
        Self::Utf8,
        Self::Utf16Le,
        Self::Utf16Be,
        Self::Utf32Le,
        Self::Utf32Be,
    ];

    /// Bytes per code unit, or `None` for a code page this build does not
    /// decode.
    pub const fn unit_bytes(self) -> Option<usize> {
        match self {
            Self::Ascii | Self::Utf8 | Self::CodePage(1252 | 65001) => Some(1),
            Self::Utf16Le | Self::Utf16Be => Some(2),
            Self::Utf32Le | Self::Utf32Be => Some(4),
            Self::CodePage(_) => None,
        }
    }

    fn id_tag(self) -> (u8, u16) {
        match self {
            Self::Ascii => (0, 0),
            Self::Utf8 => (1, 0),
            Self::Utf16Le => (2, 0),
            Self::Utf16Be => (3, 0),
            Self::Utf32Le => (4, 0),
            Self::Utf32Be => (5, 0),
            Self::CodePage(page) => (6, page),
        }
    }
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ascii => f.write_str("ASCII"),
            Self::Utf8 => f.write_str("UTF-8"),
            Self::Utf16Le => f.write_str("UTF-16LE"),
            Self::Utf16Be => f.write_str("UTF-16BE"),
            Self::Utf32Le => f.write_str("UTF-32LE"),
            Self::Utf32Be => f.write_str("UTF-32BE"),
            Self::CodePage(page) => write!(f, "code page {page}"),
        }
    }
}

/// The report schema marker. It serializes as [`SCHEMA`] and refuses any
/// other value when read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Schema;

impl Serialize for Schema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(SCHEMA)
    }
}

impl<'de> Deserialize<'de> for Schema {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        if value == SCHEMA {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format_args!(
                "unsupported strings report schema (expected {SCHEMA})"
            )))
        }
    }
}

/// Stable item id: the first 16 hex digits of SHA-256 over (form tag,
/// primary span, encoding). An item without file bytes has no span, so it
/// hashes in its place the call-site RVA of a form built in modeled memory,
/// the fields that tell strings at one call site apart (a `std::string`'s
/// layout and argument position, a stack buffer's write sites, a decoder's
/// and caller's RVAs), and its stored text. Two such items share an id only
/// when all of these agree, that is, when they report the same string.
/// §4.2 names only (form, span, encoding); this extends it for the forms
/// that have no span.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StringId(String);

impl StringId {
    /// `text` is the item's stored text; it is an input only when `primary`
    /// is `None`.
    pub fn derive(form: &Form, primary: Option<&Span>, encoding: Encoding, text: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"aletheia.strings.id/1\0");
        hasher.update(form.tag().as_bytes());
        hasher.update([0]);
        match primary {
            Some(span) => {
                hasher.update(b"F");
                hasher.update((span.file_offset as u64).to_le_bytes());
                hasher.update((span.size as u64).to_le_bytes());
                match span.rva {
                    Some(rva) => {
                        hasher.update([1]);
                        hasher.update(rva.to_le_bytes());
                    }
                    None => hasher.update([0]),
                }
            }
            None => {
                match form.site() {
                    Some(site) => {
                        hasher.update(b"S");
                        hasher.update(site.to_le_bytes());
                    }
                    None => hasher.update(b"N"),
                }
                // A call site can anchor several strings: two std::string
                // arguments, stack buffers built by different stores, or the
                // separate ranges one decoder run wrote. Fixed-width fields
                // and length-prefixed lists keep the hash input unambiguous.
                match form {
                    Form::StdString { layout, object } => {
                        hasher.update([layout.id_tag(), object.position]);
                    }
                    Form::Stack { writes, .. } => {
                        hasher.update((writes.len() as u64).to_le_bytes());
                        for write in writes {
                            hasher.update(write.instruction_rva.to_le_bytes());
                            hasher.update([write.width]);
                        }
                    }
                    Form::Decoded {
                        decoder_rva,
                        caller_rva,
                        ..
                    } => {
                        hasher.update(decoder_rva.to_le_bytes());
                        hasher.update(caller_rva.to_le_bytes());
                    }
                    _ => {}
                }
                hasher.update(b"T");
                hasher.update((text.len() as u64).to_le_bytes());
                hasher.update(text.as_bytes());
            }
        }
        let (tag, page) = encoding.id_tag();
        hasher.update([tag]);
        hasher.update(page.to_le_bytes());
        let digest = hasher.finalize();
        let mut text = String::with_capacity(ID_HEX_DIGITS);
        for byte in &digest[..ID_HEX_DIGITS / 2] {
            text.push(hex_digit(byte >> 4));
            text.push(hex_digit(byte & 0x0f));
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble & 0x0f)])
}

fn is_lower_hex(text: &str, digits: usize) -> bool {
    text.len() == digits
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl TryFrom<String> for StringId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_lower_hex(&value, ID_HEX_DIGITS) {
            Ok(Self(value))
        } else {
            Err(format!(
                "a string id is {ID_HEX_DIGITS} lowercase hex digits"
            ))
        }
    }
}

impl From<StringId> for String {
    fn from(value: StringId) -> Self {
        value.0
    }
}

impl fmt::Display for StringId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How a string is stored or built. Declaration order is the form order used
/// for sorting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Form {
    /// Text found by the region scanner (§4.3).
    Literal,
    /// A counted string whose length prefix covers exactly its units.
    LengthPrefixed { prefix: PrefixKind },
    /// A Go or Rust (pointer, length) slice.
    Slice {
        lang: SliceLanguage,
        pair: PairEvidence,
    },
    /// A CLR `#US` heap entry and the `ldstr` sites that load it.
    ClrUserString {
        heap_offset: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ldstr: Vec<IlSite>,
    },
    /// An `RT_STRING` or `RT_MESSAGETABLE` entry.
    Resource {
        table: ResourceKind,
        id: u32,
        language: u16,
        module: ResourceModule,
    },
    /// A stack buffer written before the call at RVA `call`.
    Stack {
        call: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writes: Vec<WriteSite>,
    },
    /// A `std::basic_string` object passed to a call.
    StdString {
        layout: StdStringLayout,
        object: CallArgument,
    },
    /// Bytes that a bounded transform chain turns into text (§4.4).
    Transformed {
        chain: Vec<ChainStep>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        key_evidence: Vec<KeyEvidence>,
    },
    /// Output of a decoder evaluated at one call site (§4.5). RVAs.
    Decoded {
        decoder_rva: u32,
        call_site: u32,
        caller_rva: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<ArgValue>,
        model: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        stubs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stopped: Option<StopReason>,
    },
}

impl Form {
    /// The serialized `kind` of this form; part of [`StringId`].
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::LengthPrefixed { .. } => "length_prefixed",
            Self::Slice { .. } => "slice",
            Self::ClrUserString { .. } => "clr_user_string",
            Self::Resource { .. } => "resource",
            Self::Stack { .. } => "stack",
            Self::StdString { .. } => "std_string",
            Self::Transformed { .. } => "transformed",
            Self::Decoded { .. } => "decoded",
        }
    }

    /// Position in the form order used for sorting.
    pub const fn order(&self) -> u8 {
        match self {
            Self::Literal => 0,
            Self::LengthPrefixed { .. } => 1,
            Self::Slice { .. } => 2,
            Self::ClrUserString { .. } => 3,
            Self::Resource { .. } => 4,
            Self::Stack { .. } => 5,
            Self::StdString { .. } => 6,
            Self::Transformed { .. } => 7,
            Self::Decoded { .. } => 8,
        }
    }

    /// The call-site RVA that anchors a form built in modeled memory.
    pub const fn site(&self) -> Option<u32> {
        match self {
            Self::Stack { call, .. } => Some(*call),
            Self::StdString { object, .. } => Some(object.call_rva),
            Self::Decoded { call_site, .. } => Some(*call_site),
            _ => None,
        }
    }

    /// The T17 truth `strings[].storage` value this form is scored as
    /// (§4.2), or `None` for forms T17 has no value for yet.
    pub fn truth_storage(&self) -> Option<&'static str> {
        match self {
            Self::Literal => Some("literal"),
            Self::Resource {
                table: ResourceKind::StringTable,
                ..
            } => Some("resource"),
            Self::Resource {
                table: ResourceKind::MessageTable,
                ..
            } => Some("message_table"),
            Self::Stack { writes, .. } => Some(
                if writes.iter().any(|write| matches!(write.width, 16 | 32)) {
                    "vector"
                } else {
                    "stack"
                },
            ),
            Self::Transformed { .. } | Self::Decoded { .. } => Some("decoded"),
            Self::ClrUserString { .. } => Some("managed"),
            Self::LengthPrefixed { .. } | Self::Slice { .. } | Self::StdString { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefixKind {
    U8,
    U16,
    U32,
    DelphiShortString,
    DelphiAnsiString,
    DelphiUnicodeString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SliceLanguage {
    Go,
    Rust,
}

/// Why a (pointer, length) pair is believed (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PairEvidence {
    /// A relocated pointer followed by its length, stored at `pair`.
    Relocated { pair: Span },
    /// A read-only address and an immediate length in adjacent argument
    /// positions of the call at `call_rva`.
    AdjacentArguments { call_rva: u32, pointer_position: u8 },
    /// Adjacent 8-byte stores, the first at `store_rva`.
    AdjacentStores { store_rva: u32 },
}

/// One `ldstr` site: T18's own (method token, IL offset) pair, so the model
/// does not wait on T03-M10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IlSite {
    pub method_token: u32,
    pub il_offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    StringTable,
    MessageTable,
}

/// The module a resource string came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResourceModule {
    /// The analyzed image.
    Image,
    /// An analyst-chosen `.mui` companion; a checksum mismatch is reported,
    /// not refused.
    Mui { checksum_matches: bool },
}

/// One store that wrote part of a modeled buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteSite {
    pub instruction_rva: u32,
    /// Store width in bytes; 16 and 32 are vector stores.
    pub width: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdStringLayout {
    /// MSVC x64, `_ITERATOR_DEBUG_LEVEL=0`.
    MsvcRelease,
    /// MSVC x64 with the debug iterator proxy at offset 0.
    MsvcDebug,
    /// libstdc++ `{ptr, size, buf[16]}`.
    Libstdcxx,
}

impl StdStringLayout {
    /// Fixed tag hashed into [`StringId`], independent of declaration order.
    const fn id_tag(self) -> u8 {
        match self {
            Self::MsvcRelease => 0,
            Self::MsvcDebug => 1,
            Self::Libstdcxx => 2,
        }
    }
}

/// An argument of one call: the call's RVA and the argument position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallArgument {
    pub call_rva: u32,
    pub position: u8,
}

/// One step of a transform chain, as reported. `transform` is the stable
/// transform name of `strings::transform` (for example `xor`), and
/// `parameters` its canonical parameter text (for example `key=5a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStep {
    pub transform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parameters: String,
}

/// An immediate in the referencing function that equals a transform key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEvidence {
    pub instruction_rva: u32,
    pub value: u64,
}

/// One argument of a decoder call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgValue {
    pub position: u8,
    pub value: ArgKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArgKind {
    Constant {
        value: u64,
    },
    /// A pointer; `span` is set when it points into file-backed bytes.
    Pointer {
        va: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        span: Option<Span>,
    },
    Unknown,
}

/// Why a decoder run stopped (§4.5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StopReason {
    UnknownOperation { mnemonic: String },
    UnmodeledCall,
    StepBudget,
    MemoryBudget,
    Divergent,
    NoWrites,
    NotText,
    NoWriteOrigins,
}

/// The five user-facing labels of master-plan contract C4, serialized with
/// the same names as the C4 label set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimLabel {
    Proved,
    Tested,
    Observed,
    Heuristic,
    Rejected,
}

/// How a proved string was derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProofMethod {
    /// A bounded decode of file bytes (literal, prefixed, resource, `#US`).
    BoundedDecode,
    /// One relocated pair, or adjacent arguments at one call (slices).
    PairEvidence,
    /// Concrete IR evaluation where every input byte is file-backed or a
    /// proven constant and no stub supplied a value (master plan A27).
    ConcreteEvaluation { model: String },
}

/// The one C4 claim of an item (§4.2). It describes the derivation; the
/// item's references show use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "label", rename_all = "snake_case")]
pub enum Claim {
    Proved {
        method: ProofMethod,
    },
    /// Agreement on `runs` inputs. `emulated` runs name their model and the
    /// stubs that supplied values (A27); never shown as proved or observed.
    Tested {
        runs: u32,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        emulated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        stubs: Vec<String>,
    },
    /// Matching writes in `runs` recorded live or replay runs (never an
    /// emulator trace).
    Observed {
        runs: u32,
    },
    Heuristic {
        reason: String,
    },
    Rejected {
        reason: String,
    },
}

impl Claim {
    /// The claim of text decoded from file bytes under §4.3's rules.
    pub const fn bounded_decode() -> Self {
        Self::Proved {
            method: ProofMethod::BoundedDecode,
        }
    }

    pub const fn label(&self) -> ClaimLabel {
        match self {
            Self::Proved { .. } => ClaimLabel::Proved,
            Self::Tested { .. } => ClaimLabel::Tested,
            Self::Observed { .. } => ClaimLabel::Observed,
            Self::Heuristic { .. } => ClaimLabel::Heuristic,
            Self::Rejected { .. } => ClaimLabel::Rejected,
        }
    }

    /// One line for reports and views, for example `tested on 3 emulated
    /// runs (model ir2-v1; stubs HeapAlloc)`.
    pub fn summary(&self) -> String {
        match self {
            Self::Proved { method } => match method {
                ProofMethod::BoundedDecode => "proved (bounded decode)".into(),
                ProofMethod::PairEvidence => "proved (pointer and length pair)".into(),
                ProofMethod::ConcreteEvaluation { model } => {
                    format!("proved (concrete IR evaluation, model {model})")
                }
            },
            Self::Tested {
                runs,
                emulated,
                model,
                stubs,
            } => {
                let noun = match (*emulated, *runs == 1) {
                    (true, true) => "emulated run",
                    (true, false) => "emulated runs",
                    (false, true) => "input",
                    (false, false) => "inputs",
                };
                let mut text = format!("tested on {runs} {noun}");
                let mut details = Vec::new();
                if let Some(model) = model {
                    details.push(format!("model {model}"));
                }
                if !stubs.is_empty() {
                    details.push(format!("stubs {}", stubs.join(", ")));
                }
                if !details.is_empty() {
                    text.push_str(&format!(" ({})", details.join("; ")));
                }
                text
            }
            Self::Observed { runs } => {
                format!(
                    "observed on {runs} run{}",
                    if *runs == 1 { "" } else { "s" }
                )
            }
            Self::Heuristic { reason } => format!("heuristic ({reason})"),
            Self::Rejected { reason } => format!("rejected ({reason})"),
        }
    }
}

/// A content class (§4.7). `Ioc` carries a T11 `intel::ioc::classify` kind
/// by name, so the model does not depend on T11.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Class {
    Ioc { ioc: String },
    Guid,
    PemBlock,
    FormatString,
    UserAgent,
    CommandLine,
    WmiQuery,
    EnvironmentVariable,
    ApiName,
    SourcePath,
    Base64Blob,
    HexBlob,
    ErrorMessage,
}

/// Deterministic rank with its visible integer factors (§4.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rank {
    pub score: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub factors: Vec<RankFactor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankFactor {
    pub factor: Factor,
    pub value: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Factor {
    CodeReferenced,
    LibraryOnly,
    Recovered,
    Class,
    Resource,
    CharacterQuality,
    Length,
    AnalystMark,
}

/// Placement and display flags (§4.2, §4.10).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flags {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_library: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_overlay: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_resource: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub display_spoofing: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
}

impl Flags {
    pub const fn is_empty(&self) -> bool {
        !(self.in_library
            || self.in_overlay
            || self.in_resource
            || self.display_spoofing
            || self.sensitive)
    }
}

/// One recovered string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringItem {
    pub id: StringId,
    /// At most [`MAX_TEXT_UNITS`] code points of the string.
    pub text: String,
    /// Code points in the whole string, saturating at `u32::MAX`.
    pub units: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    pub encoding: Encoding,
    pub form: Form,
    /// File-backed bytes, primary span first; empty for modeled memory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bytes: Vec<Span>,
    #[serde(default)]
    pub references: References,
    pub claim: Claim,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<Class>,
    #[serde(default)]
    pub rank: Rank,
    #[serde(default, skip_serializing_if = "Flags::is_empty")]
    pub flags: Flags,
}

impl StringItem {
    /// An item with its id derived by [`StringId::derive`] from (form, first
    /// span, encoding, and, without a span, its text) and empty references,
    /// classes, rank, and flags.
    pub fn new(
        form: Form,
        encoding: Encoding,
        text: String,
        units: u32,
        truncated: bool,
        bytes: Vec<Span>,
        claim: Claim,
    ) -> Self {
        let id = StringId::derive(&form, bytes.first(), encoding, &text);
        Self {
            id,
            text,
            units,
            truncated,
            encoding,
            form,
            bytes,
            references: References::default(),
            claim,
            classes: Vec::new(),
            rank: Rank::default(),
            flags: Flags::default(),
        }
    }

    pub fn primary_span(&self) -> Option<&Span> {
        self.bytes.first()
    }

    /// The first [`PREVIEW_UNITS`] code points of [`Self::text`].
    pub fn preview(&self) -> &str {
        match self.text.char_indices().nth(PREVIEW_UNITS) {
            Some((end, _)) => &self.text[..end],
            None => &self.text,
        }
    }

    /// Items with file bytes sort first by file offset, then items anchored
    /// at a call site by its RVA, then anything else.
    fn anchor(&self) -> (u8, u64) {
        match (self.primary_span(), self.form.site()) {
            (Some(span), _) => (0, span.file_offset as u64),
            (None, Some(site)) => (1, u64::from(site)),
            (None, None) => (2, 0),
        }
    }

    fn report_order(&self, other: &Self) -> Ordering {
        self.anchor()
            .cmp(&other.anchor())
            .then_with(|| self.form.order().cmp(&other.form.order()))
            .then_with(|| self.encoding.cmp(&other.encoding))
            .then_with(|| self.id.cmp(&other.id))
            .then_with(|| self.text.cmp(&other.text))
            .then_with(|| self.units.cmp(&other.units))
    }
}

/// Why a scanner candidate was not kept (§4.10 coverage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropRule {
    /// Fewer code points than the minimum.
    TooShort,
    /// Only whitespace.
    WhitespaceOnly,
    /// A UTF-16 or UTF-32 Han, kana, or Hangul run whose text does not end
    /// at a NUL code unit or the region end.
    Unterminated,
    /// Lost overlap resolution to a longer hit.
    Overlap,
}

/// A budget whose exhaustion is counted (§4.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    /// The item limit stopped the scan.
    Items,
    /// A string's stored text was truncated.
    TextUnits,
    /// An overlap cluster reached its size limit and was resolved early.
    Cluster,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCount {
    pub rule: DropRule,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitCount {
    pub limit: Limit,
    pub count: u64,
}

/// What kind of file region bytes came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RegionTag {
    Headers,
    /// A section's raw data, by section-table index.
    Section {
        index: u16,
    },
    Overlay,
    /// A resource payload, by its index in the resource listing.
    Resource {
        index: u32,
    },
    /// A buffer that is not a PE region (a derived artifact, a test input).
    Buffer,
}

/// Bytes one encoding's scanner examined in a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodingBytes {
    pub encoding: Encoding,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionCoverage {
    pub tag: RegionTag,
    pub file_offset: usize,
    pub size: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanned: Vec<EncodingBytes>,
    /// File offset of the first hit a limit omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<usize>,
    /// Not scanned: its end overflows the address space, or a limit stopped
    /// the scan in an earlier region.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
}

/// What was examined and why results were dropped (§4.10). A complete scan
/// never implies that no other strings exist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<RegionCoverage>,
    #[serde(default)]
    pub kept: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<RuleCount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_by_limit: Vec<LimitCount>,
}

impl Coverage {
    pub fn count_drop(&mut self, rule: DropRule, count: u64) {
        if count == 0 {
            return;
        }
        match self.dropped.binary_search_by(|entry| entry.rule.cmp(&rule)) {
            Ok(index) => {
                self.dropped[index].count = self.dropped[index].count.saturating_add(count);
            }
            Err(index) => self.dropped.insert(index, RuleCount { rule, count }),
        }
    }

    pub fn count_limit(&mut self, limit: Limit, count: u64) {
        if count == 0 {
            return;
        }
        match self
            .omitted_by_limit
            .binary_search_by(|entry| entry.limit.cmp(&limit))
        {
            Ok(index) => {
                let entry = &mut self.omitted_by_limit[index];
                entry.count = entry.count.saturating_add(count);
            }
            Err(index) => self
                .omitted_by_limit
                .insert(index, LimitCount { limit, count }),
        }
    }

    pub fn dropped(&self, rule: DropRule) -> u64 {
        self.dropped
            .iter()
            .find(|entry| entry.rule == rule)
            .map_or(0, |entry| entry.count)
    }

    pub fn omitted(&self, limit: Limit) -> u64 {
        self.omitted_by_limit
            .iter()
            .find(|entry| entry.limit == limit)
            .map_or(0, |entry| entry.count)
    }
}

/// `aletheia.strings` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema: Schema,
    /// Lowercase hex SHA-256 of the analyzed file.
    pub sample_sha256: String,
    #[serde(default)]
    pub items: Vec<StringItem>,
    #[serde(default)]
    pub coverage: Coverage,
}

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("the strings report is {size} bytes; the limit is {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("the strings report is not valid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the strings report has {count} items; the limit is {MAX_ITEMS}")]
    TooManyItems { count: usize },
    #[error("item {index} stores more than {MAX_TEXT_UNITS} code points")]
    TextTooLong { index: usize },
    #[error("sample_sha256 is not 64 lowercase hex digits")]
    SampleHash,
}

impl Report {
    /// A report with its items in report order.
    pub fn new(sample_sha256: String, items: Vec<StringItem>, coverage: Coverage) -> Self {
        let mut report = Self {
            schema: Schema,
            sample_sha256,
            items,
            coverage,
        };
        report.sort();
        report
    }

    /// Puts items in report order: (file offset or call-site RVA, form,
    /// encoding), then id and text.
    pub fn sort(&mut self) {
        self.items.sort_by(StringItem::report_order);
    }

    pub fn item(&self, id: &StringId) -> Option<&StringItem> {
        self.items.iter().find(|item| &item.id == id)
    }

    /// Reads a serialized report. The size is checked before parsing; an
    /// unknown schema, more than [`MAX_ITEMS`] items, an oversized text, or a
    /// malformed sample hash is refused. Unknown fields are accepted (v1
    /// grows by defaulted fields).
    pub fn from_json(bytes: &[u8]) -> Result<Self, ReportError> {
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(ReportError::TooLarge {
                size: bytes.len(),
                limit: MAX_REPORT_BYTES,
            });
        }
        let report: Self = serde_json::from_slice(bytes)?;
        if report.items.len() > MAX_ITEMS {
            return Err(ReportError::TooManyItems {
                count: report.items.len(),
            });
        }
        if let Some(index) = report
            .items
            .iter()
            .position(|item| item.text.chars().nth(MAX_TEXT_UNITS).is_some())
        {
            return Err(ReportError::TextTooLong { index });
        }
        if !is_lower_hex(&report.sample_sha256, 64) {
            return Err(ReportError::SampleHash);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::triage::{Reference, ReferenceKind};

    const SAMPLE: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn span(file_offset: usize, size: usize, rva: Option<u32>) -> Span {
        Span {
            rva,
            file_offset,
            size,
        }
    }

    fn literal(file_offset: usize, encoding: Encoding, text: &str) -> StringItem {
        StringItem::new(
            Form::Literal,
            encoding,
            text.into(),
            text.chars().count() as u32,
            false,
            vec![span(
                file_offset,
                text.len(),
                Some(0x1000 + file_offset as u32),
            )],
            Claim::bounded_decode(),
        )
    }

    fn decoded(call_site: u32) -> StringItem {
        StringItem::new(
            Form::Decoded {
                decoder_rva: 0x1200,
                call_site,
                caller_rva: 0x1100,
                args: vec![ArgValue {
                    position: 0,
                    value: ArgKind::Constant { value: 7 },
                }],
                model: "ir-v1".into(),
                stubs: Vec::new(),
                stopped: None,
            },
            Encoding::Ascii,
            "decoded".into(),
            7,
            false,
            Vec::new(),
            Claim::Proved {
                method: ProofMethod::ConcreteEvaluation {
                    model: "ir-v1".into(),
                },
            },
        )
    }

    #[test]
    fn ids_are_sixteen_hex_digits_and_depend_on_each_input() {
        let base = StringId::derive(
            &Form::Literal,
            Some(&span(16, 8, Some(0x2010))),
            Encoding::Ascii,
            "",
        );
        assert_eq!(base.as_str().len(), ID_HEX_DIGITS);
        assert!(is_lower_hex(base.as_str(), ID_HEX_DIGITS));
        let variants = [
            StringId::derive(
                &Form::Literal,
                Some(&span(17, 8, Some(0x2010))),
                Encoding::Ascii,
                "",
            ),
            StringId::derive(
                &Form::Literal,
                Some(&span(16, 9, Some(0x2010))),
                Encoding::Ascii,
                "",
            ),
            StringId::derive(
                &Form::Literal,
                Some(&span(16, 8, None)),
                Encoding::Ascii,
                "",
            ),
            StringId::derive(
                &Form::Literal,
                Some(&span(16, 8, Some(0x2010))),
                Encoding::Utf8,
                "",
            ),
            StringId::derive(
                &Form::LengthPrefixed {
                    prefix: PrefixKind::U8,
                },
                Some(&span(16, 8, Some(0x2010))),
                Encoding::Ascii,
                "",
            ),
            StringId::derive(
                &Form::Literal,
                Some(&span(16, 8, Some(0x2010))),
                Encoding::CodePage(1252),
                "",
            ),
            StringId::derive(
                &Form::Literal,
                Some(&span(16, 8, Some(0x2010))),
                Encoding::CodePage(65001),
                "",
            ),
        ];
        for (index, variant) in variants.iter().enumerate() {
            assert_ne!(variant, &base, "variant {index}");
            for other in &variants[index + 1..] {
                assert_ne!(variant, other);
            }
        }
        // Same inputs, same id; text is not an input.
        let again = literal(16, Encoding::Ascii, "other text");
        assert_eq!(
            again.id,
            StringId::derive(
                &Form::Literal,
                Some(&span(16, 10, Some(0x1010))),
                Encoding::Ascii,
                "unrelated"
            )
        );
        // Items without file bytes are told apart by their call site.
        assert_ne!(decoded(0x1300).id, decoded(0x1304).id);
        assert_eq!(decoded(0x1300).id, decoded(0x1300).id);
    }

    #[test]
    fn strings_without_file_bytes_at_one_call_site_get_distinct_ids() {
        const CALL: u32 = 0x1400;
        let modeled = |form: Form, text: &str| {
            StringItem::new(
                form,
                Encoding::Utf16Le,
                text.into(),
                text.chars().count() as u32,
                false,
                Vec::new(),
                Claim::Tested {
                    runs: 1,
                    emulated: true,
                    model: Some("ir2-v1".into()),
                    stubs: Vec::new(),
                },
            )
        };
        let stack = |first_store: u32, text: &str| {
            modeled(
                Form::Stack {
                    call: CALL,
                    writes: vec![
                        WriteSite {
                            instruction_rva: first_store,
                            width: 8,
                        },
                        WriteSite {
                            instruction_rva: first_store + 8,
                            width: 8,
                        },
                    ],
                },
                text,
            )
        };
        let std_string = |position: u8| {
            modeled(
                Form::StdString {
                    layout: StdStringLayout::MsvcRelease,
                    object: CallArgument {
                        call_rva: CALL,
                        position,
                    },
                },
                "same text",
            )
        };
        let decoded_range = |text: &str| {
            modeled(
                Form::Decoded {
                    decoder_rva: 0x1200,
                    call_site: CALL,
                    caller_rva: 0x1100,
                    args: Vec::new(),
                    model: "ir2-v1".into(),
                    stubs: Vec::new(),
                    stopped: None,
                },
                text,
            )
        };
        // MessageBoxW(hwnd, text, caption, type) with both strings built on
        // the stack: same call, same encoding, different stores and text.
        let text = stack(0x13a0, "Hello");
        let caption = stack(0x13c0, "Caption");
        // Two std::string arguments of one call holding equal text.
        let first = std_string(1);
        let second = std_string(2);
        // One decoder run whose output landed in two separate ranges.
        let low = decoded_range("first range");
        let high = decoded_range("second range");
        // Equal stores, different text, still apart.
        let same_stores = stack(0x13a0, "Hellp");

        let items = [&text, &caption, &first, &second, &low, &high, &same_stores];
        for (index, item) in items.iter().enumerate() {
            for other in &items[index + 1..] {
                assert_ne!(item.id, other.id, "{} / {}", item.text, other.text);
            }
        }
        let report = Report::new(
            SAMPLE.into(),
            items.iter().map(|item| (*item).clone()).collect(),
            Coverage::default(),
        );
        for item in items {
            assert_eq!(report.item(&item.id), Some(item));
        }

        // Deterministic: the same item always gets the same id, across
        // processes too (pinned).
        assert_eq!(stack(0x13a0, "Hello").id, text.id);
        assert_eq!(text.id.as_str(), "42becc2197b3d11f");
        // File-backed ids are unchanged by this rule (pinned from the earlier
        // derivation).
        assert_eq!(
            literal(16, Encoding::Ascii, "abcdefgh").id.as_str(),
            "735526182b72baba"
        );
    }

    #[test]
    fn string_ids_refuse_malformed_text() {
        for bad in [
            "",
            "0123",
            "0123456789ABCDEF",
            "0123456789abcdeg",
            "0123456789abcdef0",
        ] {
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<StringId>(&json).is_err(), "{bad}");
        }
        let good: StringId = serde_json::from_str("\"0123456789abcdef\"").unwrap();
        assert_eq!(good.as_str(), "0123456789abcdef");
    }

    #[test]
    fn report_order_is_offset_then_form_then_encoding() {
        let wide = literal(0x40, Encoding::Utf16Le, "wide");
        let narrow = literal(0x40, Encoding::Ascii, "narrow");
        let prefixed = StringItem::new(
            Form::LengthPrefixed {
                prefix: PrefixKind::U16,
            },
            Encoding::Ascii,
            "pref".into(),
            4,
            false,
            vec![span(0x40, 6, None)],
            Claim::bounded_decode(),
        );
        let early = literal(0x10, Encoding::Utf32Be, "early");
        let late = literal(0x400, Encoding::Ascii, "late");
        let site_low = decoded(0x10);
        let site_high = decoded(0x2000);
        let expected = vec![
            early.clone(),
            narrow.clone(),
            wide.clone(),
            prefixed.clone(),
            late.clone(),
            site_low.clone(),
            site_high.clone(),
        ];
        let shuffled = vec![site_high, late, wide, prefixed, site_low, early, narrow];
        let report = Report::new(SAMPLE.into(), shuffled.clone(), Coverage::default());
        assert_eq!(report.items, expected);
        let mut reversed = shuffled;
        reversed.reverse();
        let again = Report::new(SAMPLE.into(), reversed, Coverage::default());
        assert_eq!(
            serde_json::to_vec(&report).unwrap(),
            serde_json::to_vec(&again).unwrap()
        );
    }

    #[test]
    fn reports_round_trip_and_refuse_unknown_schemas() {
        let mut item = literal(0x200, Encoding::Utf8, "héllo");
        item.references = References {
            reference_count: 1,
            references: vec![Reference {
                instruction: span(0x400, 7, Some(0x1000)),
                function_rva: Some(0x1000),
                target_rva: 0x3000,
                target_file_offset: 0x200,
                kind: ReferenceKind::Data,
            }],
        };
        item.classes = vec![Class::Ioc { ioc: "url".into() }, Class::FormatString];
        item.rank = Rank {
            score: 7,
            factors: vec![RankFactor {
                factor: Factor::CodeReferenced,
                value: 7,
            }],
        };
        item.flags.in_overlay = true;
        let mut coverage = Coverage::default();
        coverage.count_drop(DropRule::Overlap, 2);
        coverage.count_drop(DropRule::TooShort, 5);
        coverage.count_drop(DropRule::Overlap, 1);
        coverage.count_limit(Limit::TextUnits, 1);
        assert_eq!(coverage.dropped[0].rule, DropRule::TooShort);
        assert_eq!(coverage.dropped(DropRule::Overlap), 3);
        let report = Report::new(SAMPLE.into(), vec![item, decoded(0x1300)], coverage);
        let json = serde_json::to_vec(&report).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["items"][0]["encoding"], "utf8");
        assert_eq!(value["items"][0]["form"]["kind"], "literal");
        assert_eq!(value["items"][0]["claim"]["label"], "proved");
        assert_eq!(
            value["items"][0]["claim"]["method"]["kind"],
            "bounded_decode"
        );
        assert_eq!(value["items"][1]["form"]["kind"], "decoded");
        let back = Report::from_json(&json).unwrap();
        assert_eq!(back, report);

        let mut unknown = value.clone();
        unknown["schema"] = "aletheia.strings/2".into();
        let error = Report::from_json(&serde_json::to_vec(&unknown).unwrap()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported strings report schema"),
            "{error}"
        );
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("schema");
        assert!(Report::from_json(&serde_json::to_vec(&missing).unwrap()).is_err());

        // v1 grows by defaulted fields: an unknown field is accepted.
        let mut grown = value.clone();
        grown["items"][0]["future_field"] = 1.into();
        grown["coverage"]["future_counter"] = 3.into();
        assert_eq!(
            Report::from_json(&serde_json::to_vec(&grown).unwrap()).unwrap(),
            report
        );

        let mut bad_hash = value;
        bad_hash["sample_sha256"] = "XYZ".into();
        assert!(matches!(
            Report::from_json(&serde_json::to_vec(&bad_hash).unwrap()),
            Err(ReportError::SampleHash)
        ));
    }

    #[test]
    fn reports_refuse_oversized_text_and_garbage() {
        let long = "a".repeat(MAX_TEXT_UNITS + 1);
        let item = literal(0, Encoding::Ascii, &long);
        let report = Report::new(SAMPLE.into(), vec![item], Coverage::default());
        assert!(matches!(
            Report::from_json(&serde_json::to_vec(&report).unwrap()),
            Err(ReportError::TextTooLong { index: 0 })
        ));
        for garbage in [&b""[..], b"{", b"[]", b"{\"schema\":1}", b"\xff\xfe"] {
            assert!(Report::from_json(garbage).is_err());
        }
    }

    #[test]
    fn claim_summaries_follow_the_c4_labels() {
        assert_eq!(Claim::bounded_decode().summary(), "proved (bounded decode)");
        assert_eq!(Claim::bounded_decode().label(), ClaimLabel::Proved);
        let emulated = Claim::Tested {
            runs: 3,
            emulated: true,
            model: Some("ir2-v1".into()),
            stubs: vec!["HeapAlloc".into(), "HeapFree".into()],
        };
        assert_eq!(
            emulated.summary(),
            "tested on 3 emulated runs (model ir2-v1; stubs HeapAlloc, HeapFree)"
        );
        assert_eq!(emulated.label(), ClaimLabel::Tested);
        let input = Claim::Tested {
            runs: 1,
            emulated: false,
            model: None,
            stubs: Vec::new(),
        };
        assert_eq!(input.summary(), "tested on 1 input");
        assert_eq!(Claim::Observed { runs: 1 }.summary(), "observed on 1 run");
        assert_eq!(
            Claim::Heuristic {
                reason: "no write origins".into()
            }
            .summary(),
            "heuristic (no write origins)"
        );
        let json = serde_json::to_value(&input).unwrap();
        assert_eq!(json, serde_json::json!({"label": "tested", "runs": 1}));
    }

    #[test]
    fn forms_map_onto_t17_storage_values() {
        let stack = |width| Form::Stack {
            call: 0x1000,
            writes: vec![
                WriteSite {
                    instruction_rva: 0x0ff0,
                    width: 8,
                },
                WriteSite {
                    instruction_rva: 0x0ff8,
                    width,
                },
            ],
        };
        assert_eq!(stack(8).truth_storage(), Some("stack"));
        assert_eq!(stack(16).truth_storage(), Some("vector"));
        assert_eq!(stack(32).truth_storage(), Some("vector"));
        assert_eq!(Form::Literal.truth_storage(), Some("literal"));
        let resource = |table| Form::Resource {
            table,
            id: 101,
            language: 0x409,
            module: ResourceModule::Image,
        };
        assert_eq!(
            resource(ResourceKind::StringTable).truth_storage(),
            Some("resource")
        );
        assert_eq!(
            resource(ResourceKind::MessageTable).truth_storage(),
            Some("message_table")
        );
        assert_eq!(decoded(1).form.truth_storage(), Some("decoded"));
        assert_eq!(
            Form::Slice {
                lang: SliceLanguage::Go,
                pair: PairEvidence::AdjacentStores { store_rva: 4 },
            }
            .truth_storage(),
            None
        );
    }

    #[test]
    fn previews_stop_at_the_preview_limit() {
        let text: String = "ж".repeat(PREVIEW_UNITS + 10);
        let item = literal(0, Encoding::Utf8, &text);
        assert_eq!(item.preview().chars().count(), PREVIEW_UNITS);
        let short = literal(0, Encoding::Ascii, "short");
        assert_eq!(short.preview(), "short");
    }
}
