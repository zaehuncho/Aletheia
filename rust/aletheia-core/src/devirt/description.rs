//! VM description schema v1 (T12 section 4.7): a versioned, data-only account
//! of a bytecode ISA, read by the table-driven decoder in
//! [`super::bytecode`].
//!
//! A description states the record framing, how the opcode is extracted, an
//! opcode map, the operand fields of every opcode with their constant
//! transforms, and how VM registers and slots bind to native state. The
//! opcode map is an array, never a JSON object, so a duplicated opcode is
//! reported instead of silently replaced. ALVM v1, the format of
//! [`crate::fixture_vm`], ships as [`VmDescription::alvm_v1`]. `fixture_vm`
//! never reads it: it stays the independent oracle for this engine.
//!
//! Descriptions are attacker-controlled. [`VmDescription::from_json`] checks
//! the size cap before parsing, builds an order-preserving tree that rejects
//! duplicate object keys and nesting deeper than [`MAX_JSON_DEPTH`], converts
//! it field by field with `deny_unknown_fields` semantics, and validates the
//! result. Arrays longer than [`MAX_JSON_ITEMS`] and objects with more than
//! [`MAX_JSON_MEMBERS`] members are refused while parsing, so no oversized
//! tree is built. Every rejection is a [`DescriptionError`] carrying an RFC
//! 6901 JSON pointer and an [`ErrorKind`].
//!
//! Serialization is canonical ([`VmDescription::canonicalize`]): struct field
//! order, opcodes sorted by value, hex strings for constants, and no
//! spelled-out defaults or no-op transforms. A description round-trips byte
//! for byte, and two spellings of the same description serialize to the same
//! bytes.
//!
//! Versions: `version` is the major version and only [`VERSION`] is read. The
//! optional `minor` names a later compatible revision. Such a document is read
//! as long as it carries no field this build does not know, because unknown
//! fields are always refused.
//!
//! Not in v1.0, each planned as an optional field of a minor revision:
//! per-opcode `semantics` templates (T12-M1), state roles such as the VIP,
//! VSP, and context base (T12-M4), dispatch and handler sections and key
//! schedules (T12-M6), and per-handler validation claims (T12-M9).

use crate::ir::{Gpr, RegisterPart, Width};
use serde::Serialize;
use std::collections::HashMap;

/// Value of the `format` field.
pub const FORMAT: &str = "aletheia.vm-description";
/// The only major version this build reads.
pub const VERSION: u32 = 1;
/// Largest description text accepted, checked before parsing.
pub const MAX_DESCRIPTION_BYTES: usize = 4 * 1024 * 1024;
/// Deepest JSON nesting accepted; the document root is at depth 1.
pub const MAX_JSON_DEPTH: usize = 64;
/// Longest JSON array accepted while parsing, before any field is read. No
/// list in the schema is longer.
pub const MAX_JSON_ITEMS: usize = MAX_OPCODES;
/// Most members of one JSON object accepted while parsing. No object in the
/// schema has more than nine.
pub const MAX_JSON_MEMBERS: usize = 64;
/// Most opcode-map entries.
pub const MAX_OPCODES: usize = 65_536;
/// Widest opcode field, which keeps the opcode map within [`MAX_OPCODES`].
pub const MAX_OPCODE_BITS: u32 = 16;
/// Longest record.
pub const MAX_RECORD_BYTES: u32 = 64;
/// Most operand fields per opcode.
pub const MAX_OPERANDS: usize = 16;
/// Most constant transforms per field.
pub const MAX_TRANSFORMS: usize = 8;
/// Most VM registers.
pub const MAX_REGISTERS: usize = 256;
/// Most VM slots.
pub const MAX_SLOTS: u32 = 65_536;
/// Largest distance between consecutive slots.
pub const MAX_SLOT_STRIDE: u32 = 4096;
/// Longest container header.
pub const MAX_HEADER_BYTES: usize = 64;
/// Largest record count a container may declare.
pub const MAX_CONTAINER_RECORDS: u32 = 32_768;
/// Longest register, slot, or operand name, and longest mnemonic.
pub const MAX_NAME_BYTES: usize = 32;
/// Longest operand format string.
pub const MAX_FORMAT_BYTES: usize = 128;
/// Longest `origin.aletheia_version` text.
pub const MAX_VERSION_TEXT_BYTES: usize = 64;
/// Mnemonic of a record that does not decode, as in `fixture_vm`. No
/// description may use it.
pub const UNKNOWN_MNEMONIC: &str = "unknown";

/// A validated VM description. Build one with [`VmDescription::from_json`],
/// [`VmDescription::alvm_v1`], or by hand followed by
/// [`VmDescription::validate`]; the decoder re-validates what it is given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmDescription {
    /// Always [`FORMAT`].
    pub format: String,
    /// Major version, always [`VERSION`].
    pub version: u32,
    /// Compatible revision of the major version; omitted when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub minor: u32,
    pub isa: Isa,
    pub state: State,
    pub origin: Origin,
}

/// Record framing, opcode extraction, and the opcode map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Isa {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<Container>,
    pub framing: Framing,
    /// Where the opcode sits in every record.
    pub opcode: FieldLayout,
    /// The opcode map; canonical order is ascending `value`.
    pub opcodes: Vec<Opcode>,
}

/// A file wrapper around the bytecode: a fixed header and a record count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Container {
    /// Exact leading bytes, serialized as lowercase hex.
    #[serde(serialize_with = "hex::bytes")]
    pub header: Vec<u8>,
    /// The container holds 1 to `max_records` complete records.
    pub max_records: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Framing {
    /// Every record is `length` bytes.
    Fixed { length: u32 },
    /// Every opcode declares its own `length`, at most `max_length`. A record
    /// with an unknown opcode has no known length, so decoding stops there.
    Variable { max_length: u32 },
}

/// The position of one field inside a record: `size` bytes at `offset`, read
/// in `endian` order, then `bits` bits from bit `lsb`, then each `transform`
/// in order, all modulo 2^`bits`.
///
/// Layouts are equal when they read the same bits the same way, so a
/// spelled-out default equals an omitted one, as in the canonical form.
#[derive(Debug, Clone, Serialize)]
pub struct FieldLayout {
    pub offset: u32,
    /// 1, 2, 4, or 8 bytes.
    pub size: u32,
    /// Little endian when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endian: Option<Endian>,
    /// Zero when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lsb: Option<u32>,
    /// The rest of the loaded integer above `lsb` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub transform: Vec<Transform>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Endian {
    Little,
    Big,
}

/// A constant applied to a decoded field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Transform {
    pub op: TransformOp,
    #[serde(serialize_with = "hex::u64")]
    pub value: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformOp {
    Xor,
    Add,
    Sub,
}

/// One opcode-map entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Opcode {
    #[serde(serialize_with = "hex::u32")]
    pub value: u32,
    pub mnemonic: String,
    /// Record length; required with variable framing, refused with fixed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    pub operands: Vec<Operand>,
    /// Operand text with `{name}` placeholders, for example `{dst}, {src}`.
    pub format: String,
}

/// One operand field of an opcode. Fields of one opcode never overlap each
/// other or the opcode field; record bytes no field covers are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operand {
    pub name: String,
    pub kind: OperandKind,
    #[serde(flatten)]
    pub field: FieldLayout,
    /// Required value of a `reserved` field; no other kind takes one.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "hex::opt_u64"
    )]
    pub value: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperandKind {
    /// Index into `state.registers`; out of range is invalid.
    Register,
    /// Index into `state.slots`; out of range is invalid.
    Slot,
    /// A constant, shown in hex.
    Immediate,
    /// An absolute bytecode offset, shown in hex.
    Target,
    /// Must equal the operand's `value`; never shown.
    Reserved,
}

/// VM state and its binding to native state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct State {
    /// VM registers; a register operand indexes this array. Each native
    /// register holds at most one VM register, so `al` and `ah` cannot hold
    /// two, and `high8` exists only on rax, rcx, rdx, and rbx.
    pub registers: Vec<RegisterBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slots: Option<Slots>,
}

/// A VM register bound to part of one native register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisterBinding {
    pub name: String,
    pub native: Gpr,
    pub part: RegisterPart,
}

/// VM memory slots: `count` cells of `width` bits, `stride` bytes apart from
/// `base`, shown as `name[index]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Slots {
    pub name: String,
    pub count: u32,
    #[serde(serialize_with = "hex::u64")]
    pub base: u64,
    pub stride: u32,
    /// 8, 16, 32, or 64.
    pub width: u32,
}

impl Slots {
    pub fn width(&self) -> Option<Width> {
        match self.width {
            8 => Some(Width::W8),
            16 => Some(Width::W16),
            32 => Some(Width::W32),
            64 => Some(Width::W64),
            _ => None,
        }
    }

    /// Address of a slot, or `None` past the end or on overflow.
    pub fn address(&self, index: u32) -> Option<u64> {
        if index >= self.count {
            return None;
        }
        u64::from(index)
            .checked_mul(u64::from(self.stride))?
            .checked_add(self.base)
    }
}

/// Where a description came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Origin {
    pub kind: OriginKind,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "hex::opt_digest"
    )]
    pub sample_sha256: Option<[u8; 32]>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "hex::opt_u64"
    )]
    pub image_base: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aletheia_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginKind {
    Builtin,
    Static,
    Trace,
    Mixed,
}

/// Why a description was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Not well-formed JSON.
    Syntax,
    /// Larger than [`MAX_DESCRIPTION_BYTES`].
    SizeCap,
    /// Nested deeper than [`MAX_JSON_DEPTH`].
    DepthCap,
    /// An array or object with more entries than its limit.
    CountCap,
    MissingField,
    UnknownField,
    WrongType,
    /// A number outside its range, including widths and sizes.
    OutOfRange,
    /// A string or value that is not allowed here.
    InvalidValue,
    UnsupportedVersion,
    /// A repeated key, opcode, name, or native register.
    Duplicate,
    /// Two fields of one record share a bit.
    Overlap,
    /// A name or kind that refers to something the description lacks.
    InvalidReference,
}

/// A rejected description: where (an RFC 6901 JSON pointer, empty for the
/// whole document), what kind of problem, and a readable reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("Invalid VM description at {}: {reason}.", location(.pointer))]
pub struct DescriptionError {
    pub pointer: String,
    pub kind: ErrorKind,
    pub reason: String,
}

fn location(pointer: &str) -> &str {
    if pointer.is_empty() {
        "the document root"
    } else {
        pointer
    }
}

fn error(
    pointer: impl Into<String>,
    kind: ErrorKind,
    reason: impl Into<String>,
) -> DescriptionError {
    DescriptionError {
        pointer: pointer.into(),
        kind,
        reason: reason.into(),
    }
}

/// One RFC 6901 reference token.
fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn member(pointer: &str, key: &str) -> String {
    format!("{pointer}/{}", escape(key))
}

fn element(pointer: &str, index: usize) -> String {
    format!("{pointer}/{index}")
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

pub(super) fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

impl FieldLayout {
    pub fn new(offset: u32, size: u32) -> Self {
        Self {
            offset,
            size,
            endian: None,
            lsb: None,
            bits: None,
            transform: Vec::new(),
        }
    }

    pub fn lsb_bit(&self) -> u32 {
        self.lsb.unwrap_or(0)
    }

    /// Width of the decoded value in bits.
    pub fn bit_width(&self) -> u32 {
        self.bits
            .unwrap_or_else(|| self.size.saturating_mul(8).saturating_sub(self.lsb_bit()))
    }

    /// One past the last record byte the field reads.
    pub fn end(&self) -> u32 {
        self.offset.saturating_add(self.size)
    }

    /// Offset, size, byte order, lsb, and width with every default applied.
    fn effective(&self) -> (u32, u32, Endian, u32, u32) {
        let endian = match self.endian {
            Some(Endian::Big) if self.size != 1 => Endian::Big,
            _ => Endian::Little,
        };
        (
            self.offset,
            self.size,
            endian,
            self.lsb_bit(),
            self.bit_width(),
        )
    }

    /// The transforms that change a value.
    fn effective_transforms(&self) -> impl Iterator<Item = &Transform> + '_ {
        self.transform
            .iter()
            .filter(|transform| transform.value != 0)
    }

    /// Drops what does not change [`FieldLayout::extract`]: the default
    /// `lsb`, byte order, and width, a byte order on a single byte, and
    /// transforms by 0, which leave the masked value as it is.
    fn canonicalize(&mut self) {
        if self.lsb == Some(0) {
            self.lsb = None;
        }
        if self.endian == Some(Endian::Little) || self.size == 1 {
            self.endian = None;
        }
        let rest = self.size.saturating_mul(8).saturating_sub(self.lsb_bit());
        if self.bits == Some(rest) {
            self.bits = None;
        }
        self.transform.retain(|transform| transform.value != 0);
    }

    /// Reads the field from a record that starts at `record[0]`; `None` when
    /// the record is too short. Never panics, even on an unvalidated layout.
    pub fn extract(&self, record: &[u8]) -> Option<u64> {
        let start = usize::try_from(self.offset).ok()?;
        let size = usize::try_from(self.size).ok()?;
        let bytes = record.get(start..start.checked_add(size)?)?;
        let fold = |raw: u64, &byte: &u8| raw.wrapping_shl(8) | u64::from(byte);
        let raw = match self.endian.unwrap_or(Endian::Little) {
            Endian::Little => bytes.iter().rev().fold(0, fold),
            Endian::Big => bytes.iter().fold(0, fold),
        };
        let mask = mask(self.bit_width());
        let mut value = raw.checked_shr(self.lsb_bit()).unwrap_or(0) & mask;
        for transform in &self.transform {
            value = match transform.op {
                TransformOp::Xor => value ^ transform.value,
                TransformOp::Add => value.wrapping_add(transform.value),
                TransformOp::Sub => value.wrapping_sub(transform.value),
            } & mask;
        }
        Some(value)
    }

    /// Record bit positions (byte * 8 + bit) the field reads. Only meaningful
    /// after [`check_layout`] accepted the layout.
    fn record_bits(&self) -> impl Iterator<Item = u32> + '_ {
        let lsb = self.lsb_bit();
        let big = self.endian == Some(Endian::Big);
        (lsb..lsb + self.bit_width()).map(move |bit| {
            let byte = if big {
                self.size - 1 - bit / 8
            } else {
                bit / 8
            };
            (self.offset + byte) * 8 + bit % 8
        })
    }
}

impl PartialEq for FieldLayout {
    fn eq(&self, other: &Self) -> bool {
        self.effective() == other.effective()
            && self.effective_transforms().eq(other.effective_transforms())
    }
}

impl Eq for FieldLayout {}

const COVERAGE_WORDS: usize = MAX_RECORD_BYTES as usize * 8 / 64;

/// Bits of one record already claimed by a field.
struct Coverage([u64; COVERAGE_WORDS]);

impl Coverage {
    /// Claims the field's bits; `false` if any was already claimed.
    fn claim(&mut self, layout: &FieldLayout) -> bool {
        let mut free = true;
        for bit in layout.record_bits() {
            let (word, bit) = ((bit / 64) as usize, bit % 64);
            if let Some(word) = self.0.get_mut(word) {
                free &= *word & (1 << bit) == 0;
                *word |= 1 << bit;
            }
        }
        free
    }
}

/// A piece of an operand format string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FormatSegment {
    Text(String),
    /// Index into the opcode's operands.
    Operand(usize),
}

/// Splits a format string into literal text and operand references.
pub(super) fn compile_format(
    format: &str,
    operands: &[Operand],
) -> Result<Vec<FormatSegment>, (ErrorKind, String)> {
    if format.len() > MAX_FORMAT_BYTES {
        return Err((
            ErrorKind::OutOfRange,
            format!("the format is longer than {MAX_FORMAT_BYTES} bytes"),
        ));
    }
    if !format.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err((
            ErrorKind::InvalidValue,
            "the format may hold only printable ASCII".into(),
        ));
    }
    let mut segments = Vec::new();
    let mut rest = format;
    while let Some(open) = rest.find(['{', '}']) {
        if rest.as_bytes()[open] == b'}' {
            return Err((
                ErrorKind::InvalidValue,
                "unmatched `}` in the format".into(),
            ));
        }
        if open > 0 {
            segments.push(FormatSegment::Text(rest[..open].to_owned()));
        }
        let after = &rest[open + 1..];
        let close = after
            .find(['{', '}'])
            .filter(|&close| after.as_bytes()[close] == b'}')
            .ok_or((ErrorKind::InvalidValue, "unclosed `{` in the format".into()))?;
        let name = &after[..close];
        let index = operands
            .iter()
            .position(|operand| operand.name == name)
            .ok_or_else(|| {
                (
                    ErrorKind::InvalidReference,
                    format!("the format names `{name}`, which is not an operand"),
                )
            })?;
        if operands[index].kind == OperandKind::Reserved {
            return Err((
                ErrorKind::InvalidReference,
                format!("the format names reserved operand `{name}`"),
            ));
        }
        segments.push(FormatSegment::Operand(index));
        rest = &after[close + 1..];
    }
    if !rest.is_empty() {
        segments.push(FormatSegment::Text(rest.to_owned()));
    }
    Ok(segments)
}

fn check_name(name: &str, pointer: String) -> Result<(), DescriptionError> {
    let mut bytes = name.bytes();
    let valid = name.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(error(
            pointer,
            ErrorKind::InvalidValue,
            format!(
                "a name is 1 to {MAX_NAME_BYTES} ASCII letters, digits, or underscores, starting with a letter or underscore"
            ),
        ))
    }
}

fn check_mnemonic(mnemonic: &str, pointer: String) -> Result<(), DescriptionError> {
    let valid = !mnemonic.is_empty()
        && mnemonic.len() <= MAX_NAME_BYTES
        && mnemonic
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'{' && byte != b'}');
    if !valid {
        return Err(error(
            pointer,
            ErrorKind::InvalidValue,
            format!(
                "a mnemonic is 1 to {MAX_NAME_BYTES} printable ASCII characters without spaces or braces"
            ),
        ));
    }
    if mnemonic == UNKNOWN_MNEMONIC {
        return Err(error(
            pointer,
            ErrorKind::InvalidValue,
            format!("the mnemonic `{UNKNOWN_MNEMONIC}` is reserved for records that do not decode"),
        ));
    }
    Ok(())
}

/// Checks one field layout against a record of `record_bytes` bytes.
fn check_layout(
    layout: &FieldLayout,
    pointer: &str,
    record_bytes: u32,
    max_bits: u32,
) -> Result<(), DescriptionError> {
    if !matches!(layout.size, 1 | 2 | 4 | 8) {
        return Err(error(
            member(pointer, "size"),
            ErrorKind::OutOfRange,
            "a field is 1, 2, 4, or 8 bytes",
        ));
    }
    if layout
        .offset
        .checked_add(layout.size)
        .is_none_or(|end| end > record_bytes)
    {
        return Err(error(
            member(pointer, "offset"),
            ErrorKind::OutOfRange,
            format!(
                "the field at byte {} with {} bytes extends past the {record_bytes}-byte record",
                layout.offset, layout.size
            ),
        ));
    }
    let total = layout.size * 8;
    if layout.lsb_bit() >= total {
        return Err(error(
            member(pointer, "lsb"),
            ErrorKind::OutOfRange,
            format!("lsb must be below the field's {total} bits"),
        ));
    }
    let bits = layout.bit_width();
    if bits == 0 || bits > max_bits || layout.lsb_bit() + bits > total {
        return Err(error(
            member(pointer, "bits"),
            ErrorKind::OutOfRange,
            format!(
                "bits must be 1 to {} and fit above lsb",
                max_bits.min(total)
            ),
        ));
    }
    if layout.transform.len() > MAX_TRANSFORMS {
        return Err(error(
            member(pointer, "transform"),
            ErrorKind::CountCap,
            format!("at most {MAX_TRANSFORMS} transforms"),
        ));
    }
    let transforms = member(pointer, "transform");
    for (index, transform) in layout.transform.iter().enumerate() {
        if transform.value > mask(bits) {
            return Err(error(
                member(&element(&transforms, index), "value"),
                ErrorKind::OutOfRange,
                format!("the constant does not fit the field's {bits} bits"),
            ));
        }
    }
    Ok(())
}

impl VmDescription {
    /// A description with this build's format and version.
    pub fn new(isa: Isa, state: State, origin: Origin) -> Self {
        Self {
            format: FORMAT.to_owned(),
            version: VERSION,
            minor: 0,
            isa,
            state,
            origin,
        }
    }

    /// Parses, validates, and canonicalizes description JSON.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DescriptionError> {
        if bytes.len() > MAX_DESCRIPTION_BYTES {
            return Err(error(
                "",
                ErrorKind::SizeCap,
                format!(
                    "the description is {} bytes; the limit is {MAX_DESCRIPTION_BYTES}",
                    bytes.len()
                ),
            ));
        }
        let node = json::parse(bytes)?;
        let mut description = read::description(&node)?;
        description.validate()?;
        description.canonicalize();
        Ok(description)
    }

    /// Canonical JSON: two-space indentation, a trailing newline, struct
    /// field order, and the canonical form of [`VmDescription::canonicalize`].
    pub fn to_json(&self) -> String {
        let mut canonical = self.clone();
        canonical.canonicalize();
        let mut text = serde_json::to_string_pretty(&canonical)
            .expect("description types serialize to JSON without fallible maps");
        text.push('\n');
        text
    }

    /// Puts the description in canonical form, so two spellings of the same
    /// description serialize to the same bytes: opcodes in ascending order of
    /// value, and in every field layout no spelled-out default (`lsb` 0,
    /// little endian, `bits` equal to the rest of the field), no byte order
    /// on a one-byte field, and no transform by the constant 0. Transform
    /// chains are kept as written (`sub c` is not rewritten as `add -c`).
    pub fn canonicalize(&mut self) {
        self.isa.opcodes.sort_by_key(|opcode| opcode.value);
        self.isa.opcode.canonicalize();
        for opcode in &mut self.isa.opcodes {
            for operand in &mut opcode.operands {
                operand.field.canonicalize();
            }
        }
    }

    /// Checks every rule that does not depend on JSON syntax. Pointers name
    /// positions in this value as it stands, so validate before reordering.
    pub fn validate(&self) -> Result<(), DescriptionError> {
        if self.format != FORMAT {
            return Err(error(
                "/format",
                ErrorKind::InvalidValue,
                format!("expected \"{FORMAT}\""),
            ));
        }
        if self.version != VERSION {
            return Err(error(
                "/version",
                ErrorKind::UnsupportedVersion,
                format!(
                    "major version {} is not supported; this build reads version {VERSION}",
                    self.version
                ),
            ));
        }
        self.validate_isa()?;
        self.validate_state()?;
        self.validate_origin()
    }

    fn validate_isa(&self) -> Result<(), DescriptionError> {
        let isa = &self.isa;
        if let Some(container) = &isa.container {
            if container.header.len() > MAX_HEADER_BYTES {
                return Err(error(
                    "/isa/container/header",
                    ErrorKind::OutOfRange,
                    format!("the header is longer than {MAX_HEADER_BYTES} bytes"),
                ));
            }
            if !(1..=MAX_CONTAINER_RECORDS).contains(&container.max_records) {
                return Err(error(
                    "/isa/container/max_records",
                    ErrorKind::OutOfRange,
                    format!("max_records must be 1 to {MAX_CONTAINER_RECORDS}"),
                ));
            }
        }
        let (fixed, record_bytes) = match isa.framing {
            Framing::Fixed { length } => (true, length),
            Framing::Variable { max_length } => (false, max_length),
        };
        if !(1..=MAX_RECORD_BYTES).contains(&record_bytes) {
            let field = if fixed { "length" } else { "max_length" };
            return Err(error(
                member("/isa/framing", field),
                ErrorKind::OutOfRange,
                format!("a record is 1 to {MAX_RECORD_BYTES} bytes"),
            ));
        }
        check_layout(&isa.opcode, "/isa/opcode", record_bytes, MAX_OPCODE_BITS)?;
        let opcode_mask = mask(isa.opcode.bit_width());
        if isa.opcodes.is_empty() {
            return Err(error(
                "/isa/opcodes",
                ErrorKind::InvalidValue,
                "the opcode map needs at least one entry",
            ));
        }
        if isa.opcodes.len() > MAX_OPCODES {
            return Err(error(
                "/isa/opcodes",
                ErrorKind::CountCap,
                format!("at most {MAX_OPCODES} opcodes"),
            ));
        }
        let mut seen = HashMap::with_capacity(isa.opcodes.len());
        for (index, opcode) in isa.opcodes.iter().enumerate() {
            let pointer = element("/isa/opcodes", index);
            if u64::from(opcode.value) > opcode_mask {
                return Err(error(
                    member(&pointer, "value"),
                    ErrorKind::OutOfRange,
                    format!(
                        "the opcode does not fit the {}-bit opcode field",
                        isa.opcode.bit_width()
                    ),
                ));
            }
            if let Some(first) = seen.insert(opcode.value, index) {
                return Err(error(
                    member(&pointer, "value"),
                    ErrorKind::Duplicate,
                    format!(
                        "opcode {:#x} is already defined at /isa/opcodes/{first}",
                        opcode.value
                    ),
                ));
            }
            check_mnemonic(&opcode.mnemonic, member(&pointer, "mnemonic"))?;
            let length = match (fixed, opcode.length) {
                (true, None) => record_bytes,
                (true, Some(_)) => {
                    return Err(error(
                        member(&pointer, "length"),
                        ErrorKind::InvalidValue,
                        "an opcode length is only allowed with variable framing",
                    ));
                }
                (false, None) => {
                    return Err(error(
                        member(&pointer, "length"),
                        ErrorKind::MissingField,
                        "variable framing needs a length for every opcode",
                    ));
                }
                (false, Some(length)) => {
                    if length < isa.opcode.end() || length > record_bytes {
                        return Err(error(
                            member(&pointer, "length"),
                            ErrorKind::OutOfRange,
                            format!(
                                "the length must hold the opcode field ({} bytes) and be at most {record_bytes}",
                                isa.opcode.end()
                            ),
                        ));
                    }
                    length
                }
            };
            self.validate_operands(opcode, &pointer, length)?;
        }
        Ok(())
    }

    fn validate_operands(
        &self,
        opcode: &Opcode,
        pointer: &str,
        length: u32,
    ) -> Result<(), DescriptionError> {
        let operands_pointer = member(pointer, "operands");
        if opcode.operands.len() > MAX_OPERANDS {
            return Err(error(
                operands_pointer,
                ErrorKind::CountCap,
                format!("at most {MAX_OPERANDS} operands"),
            ));
        }
        let mut coverage = Coverage([0; COVERAGE_WORDS]);
        coverage.claim(&self.isa.opcode);
        for (index, operand) in opcode.operands.iter().enumerate() {
            let pointer = element(&operands_pointer, index);
            check_name(&operand.name, member(&pointer, "name"))?;
            if let Some(first) = opcode.operands[..index]
                .iter()
                .position(|other| other.name == operand.name)
            {
                return Err(error(
                    member(&pointer, "name"),
                    ErrorKind::Duplicate,
                    format!(
                        "operand `{}` is already defined at {operands_pointer}/{first}",
                        operand.name
                    ),
                ));
            }
            check_layout(&operand.field, &pointer, length, 64)?;
            if !coverage.claim(&operand.field) {
                return Err(error(
                    pointer,
                    ErrorKind::Overlap,
                    "the field shares record bits with the opcode or an earlier operand",
                ));
            }
            let kind_pointer = member(&pointer, "kind");
            match operand.kind {
                OperandKind::Register if self.state.registers.is_empty() => {
                    return Err(error(
                        kind_pointer,
                        ErrorKind::InvalidReference,
                        "a register operand needs state.registers",
                    ));
                }
                OperandKind::Slot if self.state.slots.is_none() => {
                    return Err(error(
                        kind_pointer,
                        ErrorKind::InvalidReference,
                        "a slot operand needs state.slots",
                    ));
                }
                _ => {}
            }
            let value_pointer = member(&pointer, "value");
            match (operand.kind, operand.value) {
                (OperandKind::Reserved, None) => {
                    return Err(error(
                        value_pointer,
                        ErrorKind::MissingField,
                        "a reserved operand needs its required value",
                    ));
                }
                (OperandKind::Reserved, Some(value)) if value > operand.field_mask() => {
                    return Err(error(
                        value_pointer,
                        ErrorKind::OutOfRange,
                        "the required value does not fit the field",
                    ));
                }
                (OperandKind::Reserved, Some(_)) | (_, None) => {}
                (_, Some(_)) => {
                    return Err(error(
                        value_pointer,
                        ErrorKind::InvalidValue,
                        "only a reserved operand takes a value",
                    ));
                }
            }
        }
        compile_format(&opcode.format, &opcode.operands)
            .map_err(|(kind, reason)| error(member(pointer, "format"), kind, reason))?;
        Ok(())
    }

    fn validate_state(&self) -> Result<(), DescriptionError> {
        let registers = &self.state.registers;
        if registers.len() > MAX_REGISTERS {
            return Err(error(
                "/state/registers",
                ErrorKind::CountCap,
                format!("at most {MAX_REGISTERS} registers"),
            ));
        }
        for (index, register) in registers.iter().enumerate() {
            let pointer = element("/state/registers", index);
            check_name(&register.name, member(&pointer, "name"))?;
            let earlier = &registers[..index];
            if let Some(first) = earlier.iter().position(|other| other.name == register.name) {
                return Err(error(
                    member(&pointer, "name"),
                    ErrorKind::Duplicate,
                    format!(
                        "register `{}` is already defined at /state/registers/{first}",
                        register.name
                    ),
                ));
            }
            if register.native == Gpr::Rsp {
                return Err(error(
                    member(&pointer, "native"),
                    ErrorKind::InvalidValue,
                    "rsp is the native stack pointer and cannot hold a VM register",
                ));
            }
            if register.part == RegisterPart::High8
                && !matches!(register.native, Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::Rbx)
            {
                return Err(error(
                    member(&pointer, "part"),
                    ErrorKind::InvalidValue,
                    "only rax, rcx, rdx, and rbx have a high byte (ah, ch, dh, bh)",
                ));
            }
            if let Some(first) = earlier
                .iter()
                .position(|other| other.native == register.native)
            {
                return Err(error(
                    member(&pointer, "native"),
                    ErrorKind::Duplicate,
                    format!("the native register is already bound at /state/registers/{first}"),
                ));
            }
        }
        let Some(slots) = &self.state.slots else {
            return Ok(());
        };
        check_name(&slots.name, "/state/slots/name".into())?;
        if !(1..=MAX_SLOTS).contains(&slots.count) {
            return Err(error(
                "/state/slots/count",
                ErrorKind::OutOfRange,
                format!("count must be 1 to {MAX_SLOTS}"),
            ));
        }
        let Some(width) = slots.width() else {
            return Err(error(
                "/state/slots/width",
                ErrorKind::OutOfRange,
                "a slot is 8, 16, 32, or 64 bits wide",
            ));
        };
        let bytes = width.bits() / 8;
        if !(bytes..=MAX_SLOT_STRIDE).contains(&slots.stride) {
            return Err(error(
                "/state/slots/stride",
                ErrorKind::OutOfRange,
                format!("the stride must be {bytes} to {MAX_SLOT_STRIDE} bytes"),
            ));
        }
        let last = slots
            .address(slots.count - 1)
            .and_then(|address| address.checked_add(u64::from(bytes - 1)));
        if last.is_none() {
            return Err(error(
                "/state/slots/base",
                ErrorKind::OutOfRange,
                "the slots run past the end of the 64-bit address space",
            ));
        }
        Ok(())
    }

    fn validate_origin(&self) -> Result<(), DescriptionError> {
        if let Some(version) = &self.origin.aletheia_version {
            let valid = !version.is_empty()
                && version.len() <= MAX_VERSION_TEXT_BYTES
                && version.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
            if !valid {
                return Err(error(
                    "/origin/aletheia_version",
                    ErrorKind::InvalidValue,
                    format!("1 to {MAX_VERSION_TEXT_BYTES} printable ASCII characters"),
                ));
            }
        }
        Ok(())
    }

    /// ALVM v1, the `.alvm` format of [`crate::fixture_vm`], written out as
    /// data: a header, four-byte records, opcode byte 0, and four 32-bit
    /// registers and slots bound as the fixture's lift binds them.
    pub fn alvm_v1() -> Self {
        use OperandKind::{Immediate, Register, Reserved, Slot, Target};
        let operand = |name: &str, kind, offset, size| Operand {
            name: name.to_owned(),
            kind,
            field: FieldLayout::new(offset, size),
            value: if kind == Reserved { Some(0) } else { None },
        };
        let entry = |value, mnemonic: &str, operands, format: &str| Opcode {
            value,
            mnemonic: mnemonic.to_owned(),
            length: None,
            operands,
            format: format.to_owned(),
        };
        let pair = |value, mnemonic| {
            entry(
                value,
                mnemonic,
                vec![
                    operand("dst", Register, 1, 1),
                    operand("src", Register, 2, 1),
                    operand("pad3", Reserved, 3, 1),
                ],
                "{dst}, {src}",
            )
        };
        let immediate = |value, mnemonic| {
            entry(
                value,
                mnemonic,
                vec![
                    operand("dst", Register, 1, 1),
                    operand("value", Immediate, 2, 2),
                ],
                "{dst}, {value}",
            )
        };
        let slot = |value, mnemonic, register: &str, format| {
            entry(
                value,
                mnemonic,
                vec![
                    operand(register, Register, 1, 1),
                    operand("slot", Slot, 2, 1),
                    operand("pad3", Reserved, 3, 1),
                ],
                format,
            )
        };
        let branch = |value, mnemonic| {
            entry(
                value,
                mnemonic,
                vec![
                    operand("pad1", Reserved, 1, 1),
                    operand("target", Target, 2, 2),
                ],
                "{target}",
            )
        };
        let register = |name: &str, native| RegisterBinding {
            name: name.to_owned(),
            native,
            part: RegisterPart::Low32,
        };
        Self::new(
            Isa {
                container: Some(Container {
                    header: b"ALVM\x01\r\n\0".to_vec(),
                    max_records: 1024,
                }),
                framing: Framing::Fixed { length: 4 },
                opcode: FieldLayout::new(0, 1),
                opcodes: vec![
                    immediate(0x10, "movi"),
                    pair(0x11, "mov"),
                    pair(0x12, "add"),
                    pair(0x13, "xor"),
                    immediate(0x14, "subi"),
                    entry(
                        0x15,
                        "cmpi",
                        vec![
                            operand("reg", Register, 1, 1),
                            operand("value", Immediate, 2, 2),
                        ],
                        "{reg}, {value}",
                    ),
                    slot(0x16, "load", "dst", "{dst}, {slot}"),
                    slot(0x17, "store", "src", "{slot}, {src}"),
                    branch(0x20, "jz"),
                    branch(0x21, "jmp"),
                    entry(
                        0x22,
                        "ret",
                        vec![
                            operand("pad1", Reserved, 1, 1),
                            operand("pad2", Reserved, 2, 2),
                        ],
                        "",
                    ),
                    branch(0x23, "jnz"),
                ],
            },
            State {
                registers: vec![
                    register("r0", Gpr::Rax),
                    register("r1", Gpr::Rcx),
                    register("r2", Gpr::Rdx),
                    register("r3", Gpr::R8),
                ],
                slots: Some(Slots {
                    name: "slot".into(),
                    count: 4,
                    base: 0x10000,
                    stride: 4,
                    width: 32,
                }),
            },
            Origin {
                kind: OriginKind::Builtin,
                sample_sha256: None,
                image_base: None,
                aletheia_version: None,
            },
        )
    }
}

impl Operand {
    fn field_mask(&self) -> u64 {
        mask(self.field.bit_width())
    }
}

/// Native register names, the same strings `ir::Gpr` serializes to.
const GPRS: [(&str, Gpr); 16] = [
    ("rax", Gpr::Rax),
    ("rcx", Gpr::Rcx),
    ("rdx", Gpr::Rdx),
    ("rbx", Gpr::Rbx),
    ("rsp", Gpr::Rsp),
    ("rbp", Gpr::Rbp),
    ("rsi", Gpr::Rsi),
    ("rdi", Gpr::Rdi),
    ("r8", Gpr::R8),
    ("r9", Gpr::R9),
    ("r10", Gpr::R10),
    ("r11", Gpr::R11),
    ("r12", Gpr::R12),
    ("r13", Gpr::R13),
    ("r14", Gpr::R14),
    ("r15", Gpr::R15),
];

/// Register parts, the same strings `ir::RegisterPart` serializes to.
const PARTS: [(&str, RegisterPart); 5] = [
    ("low8", RegisterPart::Low8),
    ("high8", RegisterPart::High8),
    ("low16", RegisterPart::Low16),
    ("low32", RegisterPart::Low32),
    ("full64", RegisterPart::Full64),
];

mod hex {
    use serde::Serializer;
    use std::fmt::Write;

    pub(super) fn u32<S: Serializer>(value: &u32, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{value:#x}"))
    }

    pub(super) fn u64<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{value:#x}"))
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

    pub(super) fn bytes<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(value))
    }

    pub(super) fn opt_digest<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => bytes(value, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn encode(bytes: &[u8]) -> String {
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    /// `0x` followed by 1 to 16 hex digits of either case.
    pub(super) fn parse_number(text: &str) -> Option<u64> {
        let digits = text.strip_prefix("0x")?;
        if digits.is_empty()
            || digits.len() > 16
            || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        u64::from_str_radix(digits, 16).ok()
    }

    /// An even number of hex digits of either case, at most `max` bytes.
    pub(super) fn parse_bytes(text: &str, max: usize) -> Option<Vec<u8>> {
        let (pairs, odd) = text.as_bytes().as_chunks::<2>();
        if !odd.is_empty() || pairs.len() > max {
            return None;
        }
        let digit = |byte: u8| char::from(byte).to_digit(16);
        pairs
            .iter()
            .map(|&[high, low]| Some((digit(high)? << 4 | digit(low)?) as u8))
            .collect()
    }
}

/// An order-preserving JSON tree that keeps duplicate keys out and records
/// where parsing stopped, so syntax errors also carry a pointer.
mod json {
    use super::{
        DescriptionError, ErrorKind, MAX_JSON_DEPTH, MAX_JSON_ITEMS, MAX_JSON_MEMBERS, escape,
    };
    use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::fmt;

    pub(super) enum Node {
        Null,
        Bool,
        Unsigned(u64),
        Negative,
        Float,
        Text(String),
        Array(Vec<Node>),
        Object(Vec<(String, Node)>),
    }

    impl Node {
        pub(super) fn describe(&self) -> &'static str {
            match self {
                Self::Null => "null",
                Self::Bool => "a boolean",
                Self::Unsigned(_) => "an unsigned integer",
                Self::Negative => "a negative number",
                Self::Float => "a fractional number",
                Self::Text(_) => "a string",
                Self::Array(_) => "an array",
                Self::Object(_) => "an object",
            }
        }
    }

    #[derive(Default)]
    struct Context {
        path: RefCell<Vec<String>>,
        failure: RefCell<Option<DescriptionError>>,
    }

    impl Context {
        fn pointer(&self) -> String {
            self.path
                .borrow()
                .iter()
                .map(|segment| format!("/{segment}"))
                .collect()
        }

        fn fail<E: de::Error>(&self, kind: ErrorKind, reason: String) -> E {
            let custom = E::custom(&reason);
            let mut failure = self.failure.borrow_mut();
            if failure.is_none() {
                *failure = Some(DescriptionError {
                    pointer: self.pointer(),
                    kind,
                    reason,
                });
            }
            custom
        }
    }

    #[derive(Clone, Copy)]
    struct Seed<'c> {
        context: &'c Context,
        depth: usize,
    }

    impl Seed<'_> {
        fn child(self) -> Self {
            Self {
                context: self.context,
                depth: self.depth + 1,
            }
        }
    }

    impl<'de> DeserializeSeed<'de> for Seed<'_> {
        type Value = Node;

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
            if self.depth > MAX_JSON_DEPTH {
                return Err(self.context.fail(
                    ErrorKind::DepthCap,
                    format!("JSON nesting is deeper than {MAX_JSON_DEPTH} levels"),
                ));
            }
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Seed<'_> {
        type Value = Node;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value")
        }

        fn visit_unit<E: de::Error>(self) -> Result<Node, E> {
            Ok(Node::Null)
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Node, E> {
            Ok(Node::Bool)
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Node, E> {
            Ok(Node::Unsigned(value))
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Node, E> {
            Ok(u64::try_from(value).map_or(Node::Negative, Node::Unsigned))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Node, E> {
            Ok(Node::Float)
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Node, E> {
            Ok(Node::Text(value.to_owned()))
        }

        fn visit_string<E: de::Error>(self, value: String) -> Result<Node, E> {
            Ok(Node::Text(value))
        }

        /// Fails on the first entry past [`MAX_JSON_ITEMS`], so a long array
        /// is never held in full.
        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Node, A::Error> {
            let mut items = Vec::new();
            loop {
                self.context.path.borrow_mut().push(items.len().to_string());
                let item = sequence.next_element_seed(self.child())?;
                self.context.path.borrow_mut().pop();
                match item {
                    Some(_) if items.len() == MAX_JSON_ITEMS => {
                        return Err(self.context.fail(
                            ErrorKind::CountCap,
                            format!("an array holds at most {MAX_JSON_ITEMS} entries"),
                        ));
                    }
                    Some(item) => items.push(item),
                    None => return Ok(Node::Array(items)),
                }
            }
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
            let mut members = Vec::new();
            let mut seen = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if members.len() == MAX_JSON_MEMBERS {
                    return Err(self.context.fail(
                        ErrorKind::CountCap,
                        format!("an object holds at most {MAX_JSON_MEMBERS} members"),
                    ));
                }
                self.context.path.borrow_mut().push(escape(&key));
                if !seen.insert(key.clone()) {
                    return Err(self.context.fail(
                        ErrorKind::Duplicate,
                        format!("key `{key}` appears more than once"),
                    ));
                }
                let value = map.next_value_seed(self.child())?;
                self.context.path.borrow_mut().pop();
                members.push((key, value));
            }
            Ok(Node::Object(members))
        }
    }

    pub(super) fn parse(bytes: &[u8]) -> Result<Node, DescriptionError> {
        let context = Context::default();
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        let failed = |error: serde_json::Error| {
            context.failure.take().unwrap_or_else(|| DescriptionError {
                pointer: context.pointer(),
                kind: ErrorKind::Syntax,
                reason: error.to_string(),
            })
        };
        let node = Seed {
            context: &context,
            depth: 1,
        }
        .deserialize(&mut deserializer)
        .map_err(failed)?;
        deserializer.end().map_err(failed)?;
        Ok(node)
    }
}

/// Field-by-field conversion of the JSON tree, refusing unknown fields.
mod read {
    use super::json::Node;
    use super::*;

    struct Field<'n> {
        node: &'n Node,
        pointer: String,
    }

    struct Object<'n> {
        pointer: String,
        members: &'n [(String, Node)],
    }

    fn wrong_type(field: &Field<'_>, expected: &str) -> DescriptionError {
        error(
            field.pointer.clone(),
            ErrorKind::WrongType,
            format!("expected {expected}, found {}", field.node.describe()),
        )
    }

    impl<'n> Object<'n> {
        fn new(field: &Field<'n>) -> Result<Self, DescriptionError> {
            match field.node {
                Node::Object(members) => Ok(Self {
                    pointer: field.pointer.clone(),
                    members,
                }),
                _ => Err(wrong_type(field, "an object")),
            }
        }

        fn deny_unknown(&self, allowed: &[&str]) -> Result<(), DescriptionError> {
            match self
                .members
                .iter()
                .find(|(key, _)| !allowed.contains(&key.as_str()))
            {
                Some((key, _)) => Err(error(
                    member(&self.pointer, key),
                    ErrorKind::UnknownField,
                    format!(
                        "unknown field `{key}`; expected one of {}",
                        allowed.join(", ")
                    ),
                )),
                None => Ok(()),
            }
        }

        fn optional(&self, key: &str) -> Option<Field<'n>> {
            self.members
                .iter()
                .find(|(name, _)| name == key)
                .map(|(name, node)| Field {
                    node,
                    pointer: member(&self.pointer, name),
                })
        }

        fn required(&self, key: &str) -> Result<Field<'n>, DescriptionError> {
            self.optional(key).ok_or_else(|| {
                error(
                    member(&self.pointer, key),
                    ErrorKind::MissingField,
                    format!("missing field `{key}`"),
                )
            })
        }
    }

    fn text(field: &Field<'_>) -> Result<String, DescriptionError> {
        match field.node {
            Node::Text(text) => Ok(text.clone()),
            _ => Err(wrong_type(field, "a string")),
        }
    }

    fn unsigned<T: TryFrom<u64>>(field: &Field<'_>) -> Result<T, DescriptionError> {
        match field.node {
            Node::Unsigned(value) => T::try_from(*value).map_err(|_| {
                error(
                    field.pointer.clone(),
                    ErrorKind::OutOfRange,
                    format!("{value} is out of range"),
                )
            }),
            _ => Err(wrong_type(field, "an unsigned integer")),
        }
    }

    fn hex_u64(field: &Field<'_>) -> Result<u64, DescriptionError> {
        let text = match field.node {
            Node::Text(text) => text,
            _ => return Err(wrong_type(field, "a hex string")),
        };
        hex::parse_number(text).ok_or_else(|| {
            error(
                field.pointer.clone(),
                ErrorKind::InvalidValue,
                "expected 0x followed by 1 to 16 hex digits",
            )
        })
    }

    fn hex_u32(field: &Field<'_>) -> Result<u32, DescriptionError> {
        let value = hex_u64(field)?;
        u32::try_from(value).map_err(|_| {
            error(
                field.pointer.clone(),
                ErrorKind::OutOfRange,
                format!("{value:#x} does not fit 32 bits"),
            )
        })
    }

    fn hex_bytes(field: &Field<'_>, max: usize) -> Result<Vec<u8>, DescriptionError> {
        let text = match field.node {
            Node::Text(text) => text,
            _ => return Err(wrong_type(field, "a hex byte string")),
        };
        hex::parse_bytes(text, max).ok_or_else(|| {
            error(
                field.pointer.clone(),
                ErrorKind::InvalidValue,
                format!("expected an even number of hex digits, at most {max} bytes"),
            )
        })
    }

    fn keyword<T: Copy>(field: &Field<'_>, table: &[(&str, T)]) -> Result<T, DescriptionError> {
        let text = match field.node {
            Node::Text(text) => text,
            _ => return Err(wrong_type(field, "a string")),
        };
        table
            .iter()
            .find(|(name, _)| name == text)
            .map(|&(_, value)| value)
            .ok_or_else(|| {
                let names: Vec<_> = table.iter().map(|(name, _)| *name).collect();
                error(
                    field.pointer.clone(),
                    ErrorKind::InvalidValue,
                    format!("expected one of {}", names.join(", ")),
                )
            })
    }

    fn list<T>(
        field: &Field<'_>,
        max: usize,
        mut read: impl FnMut(&Field<'_>) -> Result<T, DescriptionError>,
    ) -> Result<Vec<T>, DescriptionError> {
        let Node::Array(items) = field.node else {
            return Err(wrong_type(field, "an array"));
        };
        if items.len() > max {
            return Err(error(
                field.pointer.clone(),
                ErrorKind::CountCap,
                format!("{} entries; the limit is {max}", items.len()),
            ));
        }
        items
            .iter()
            .enumerate()
            .map(|(index, node)| {
                read(&Field {
                    node,
                    pointer: element(&field.pointer, index),
                })
            })
            .collect()
    }

    fn optional<T>(
        object: &Object<'_>,
        key: &str,
        read: impl FnOnce(&Field<'_>) -> Result<T, DescriptionError>,
    ) -> Result<Option<T>, DescriptionError> {
        object.optional(key).map(|field| read(&field)).transpose()
    }

    pub(super) fn description(node: &Node) -> Result<VmDescription, DescriptionError> {
        let root = Field {
            node,
            pointer: String::new(),
        };
        let object = Object::new(&root)?;
        // Format and version first, so a future major version is named as
        // such rather than through its first unknown field.
        let format = text(&object.required("format")?)?;
        if format != FORMAT {
            return Err(error(
                "/format",
                ErrorKind::InvalidValue,
                format!("expected \"{FORMAT}\""),
            ));
        }
        let version_field = object.required("version")?;
        let version: u32 = unsigned(&version_field)?;
        if version != VERSION {
            return Err(error(
                version_field.pointer,
                ErrorKind::UnsupportedVersion,
                format!(
                    "major version {version} is not supported; this build reads version {VERSION}"
                ),
            ));
        }
        object.deny_unknown(&["format", "version", "minor", "isa", "state", "origin"])?;
        Ok(VmDescription {
            format,
            version,
            minor: optional(&object, "minor", unsigned)?.unwrap_or(0),
            isa: isa(&object.required("isa")?)?,
            state: state(&object.required("state")?)?,
            origin: origin(&object.required("origin")?)?,
        })
    }

    fn isa(field: &Field<'_>) -> Result<Isa, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["container", "framing", "opcode", "opcodes"])?;
        Ok(Isa {
            container: optional(&object, "container", container)?,
            framing: framing(&object.required("framing")?)?,
            opcode: opcode_field(&object.required("opcode")?)?,
            opcodes: list(&object.required("opcodes")?, MAX_OPCODES, opcode)?,
        })
    }

    fn container(field: &Field<'_>) -> Result<Container, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["header", "max_records"])?;
        Ok(Container {
            header: hex_bytes(&object.required("header")?, MAX_HEADER_BYTES)?,
            max_records: unsigned(&object.required("max_records")?)?,
        })
    }

    fn framing(field: &Field<'_>) -> Result<Framing, DescriptionError> {
        #[derive(Clone, Copy)]
        enum Kind {
            Fixed,
            Variable,
        }
        let object = Object::new(field)?;
        let kind = keyword(
            &object.required("kind")?,
            &[("fixed", Kind::Fixed), ("variable", Kind::Variable)],
        )?;
        Ok(match kind {
            Kind::Fixed => {
                object.deny_unknown(&["kind", "length"])?;
                Framing::Fixed {
                    length: unsigned(&object.required("length")?)?,
                }
            }
            Kind::Variable => {
                object.deny_unknown(&["kind", "max_length"])?;
                Framing::Variable {
                    max_length: unsigned(&object.required("max_length")?)?,
                }
            }
        })
    }

    const LAYOUT_KEYS: [&str; 6] = ["offset", "size", "endian", "lsb", "bits", "transform"];

    fn layout(object: &Object<'_>) -> Result<FieldLayout, DescriptionError> {
        Ok(FieldLayout {
            offset: unsigned(&object.required("offset")?)?,
            size: unsigned(&object.required("size")?)?,
            endian: optional(object, "endian", |field| {
                keyword(field, &[("little", Endian::Little), ("big", Endian::Big)])
            })?,
            lsb: optional(object, "lsb", unsigned)?,
            bits: optional(object, "bits", unsigned)?,
            transform: optional(object, "transform", |field| {
                list(field, MAX_TRANSFORMS, transform)
            })?
            .unwrap_or_default(),
        })
    }

    fn opcode_field(field: &Field<'_>) -> Result<FieldLayout, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&LAYOUT_KEYS)?;
        layout(&object)
    }

    fn transform(field: &Field<'_>) -> Result<Transform, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["op", "value"])?;
        Ok(Transform {
            op: keyword(
                &object.required("op")?,
                &[
                    ("xor", TransformOp::Xor),
                    ("add", TransformOp::Add),
                    ("sub", TransformOp::Sub),
                ],
            )?,
            value: hex_u64(&object.required("value")?)?,
        })
    }

    fn opcode(field: &Field<'_>) -> Result<Opcode, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["value", "mnemonic", "length", "operands", "format"])?;
        Ok(Opcode {
            value: hex_u32(&object.required("value")?)?,
            mnemonic: text(&object.required("mnemonic")?)?,
            length: optional(&object, "length", unsigned)?,
            operands: list(&object.required("operands")?, MAX_OPERANDS, operand)?,
            format: text(&object.required("format")?)?,
        })
    }

    fn operand(field: &Field<'_>) -> Result<Operand, DescriptionError> {
        let object = Object::new(field)?;
        let mut allowed = vec!["name", "kind", "value"];
        allowed.extend(LAYOUT_KEYS);
        object.deny_unknown(&allowed)?;
        Ok(Operand {
            name: text(&object.required("name")?)?,
            kind: keyword(
                &object.required("kind")?,
                &[
                    ("register", OperandKind::Register),
                    ("slot", OperandKind::Slot),
                    ("immediate", OperandKind::Immediate),
                    ("target", OperandKind::Target),
                    ("reserved", OperandKind::Reserved),
                ],
            )?,
            field: layout(&object)?,
            value: optional(&object, "value", hex_u64)?,
        })
    }

    fn state(field: &Field<'_>) -> Result<State, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["registers", "slots"])?;
        Ok(State {
            registers: list(&object.required("registers")?, MAX_REGISTERS, register)?,
            slots: optional(&object, "slots", slots)?,
        })
    }

    fn register(field: &Field<'_>) -> Result<RegisterBinding, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["name", "native", "part"])?;
        Ok(RegisterBinding {
            name: text(&object.required("name")?)?,
            native: keyword(&object.required("native")?, &GPRS)?,
            part: keyword(&object.required("part")?, &PARTS)?,
        })
    }

    fn slots(field: &Field<'_>) -> Result<Slots, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["name", "count", "base", "stride", "width"])?;
        Ok(Slots {
            name: text(&object.required("name")?)?,
            count: unsigned(&object.required("count")?)?,
            base: hex_u64(&object.required("base")?)?,
            stride: unsigned(&object.required("stride")?)?,
            width: unsigned(&object.required("width")?)?,
        })
    }

    fn origin(field: &Field<'_>) -> Result<Origin, DescriptionError> {
        let object = Object::new(field)?;
        object.deny_unknown(&["kind", "sample_sha256", "image_base", "aletheia_version"])?;
        Ok(Origin {
            kind: keyword(
                &object.required("kind")?,
                &[
                    ("builtin", OriginKind::Builtin),
                    ("static", OriginKind::Static),
                    ("trace", OriginKind::Trace),
                    ("mixed", OriginKind::Mixed),
                ],
            )?,
            sample_sha256: optional(&object, "sample_sha256", |field| {
                let bytes = hex_bytes(field, 32)?;
                <[u8; 32]>::try_from(bytes).map_err(|_| {
                    error(
                        field.pointer.clone(),
                        ErrorKind::InvalidValue,
                        "a SHA-256 digest is 64 hex digits",
                    )
                })
            })?,
            image_base: optional(&object, "image_base", hex_u64)?,
            aletheia_version: optional(&object, "aletheia_version", text)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;
    use crate::devirt::bytecode::{DecodeLimits, Decoder};
    use crate::test_mutations as mutations;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/devirt/alvm_v1.description.json"
    );

    fn builtin_json() -> String {
        VmDescription::alvm_v1().to_json()
    }

    fn builtin_value() -> Value {
        serde_json::from_str(&builtin_json()).unwrap()
    }

    fn encode(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn builtin_round_trips_byte_for_byte_in_canonical_form() {
        let builtin = VmDescription::alvm_v1();
        builtin.validate().unwrap();
        let text = builtin.to_json();
        assert!(text.starts_with(concat!(
            "{\n",
            "  \"format\": \"aletheia.vm-description\",\n",
            "  \"version\": 1,\n",
            "  \"isa\": {\n",
            "    \"container\": {\n",
            "      \"header\": \"414c564d010d0a00\",\n",
            "      \"max_records\": 1024\n",
            "    },\n",
            "    \"framing\": {\n",
            "      \"kind\": \"fixed\",\n",
            "      \"length\": 4\n",
        )));
        assert!(text.ends_with("  \"origin\": {\n    \"kind\": \"builtin\"\n  }\n}\n"));
        assert!(text.contains("\"base\": \"0x10000\""));
        assert!(!text.contains("\"minor\""));
        let parsed = VmDescription::from_json(text.as_bytes()).unwrap();
        assert_eq!(parsed, builtin);
        assert_eq!(parsed.to_json(), text);

        // A compact, reordered, non-canonical spelling of the same description
        // canonicalizes to the same text.
        let mut value = builtin_value();
        value["isa"]["opcodes"].as_array_mut().unwrap().reverse();
        value["isa"]["container"]["header"] = json!("414C564D010D0A00");
        value["state"]["slots"]["base"] = json!("0x00010000");
        value["isa"]["opcodes"][0]["value"] = json!("0x0023");
        let spelled = encode(&value);
        assert_ne!(spelled, text.as_bytes());
        let reparsed = VmDescription::from_json(&spelled).unwrap();
        assert_eq!(reparsed, builtin);
        assert_eq!(reparsed.to_json(), text);
        assert!(
            reparsed
                .isa
                .opcodes
                .windows(2)
                .all(|pair| pair[0].value < pair[1].value)
        );
    }

    #[test]
    fn fixture_file_is_the_generated_builtin() {
        let canonical = builtin_json();
        let text = std::fs::read_to_string(FIXTURE)
            .unwrap_or_else(|error| panic!("read {FIXTURE}: {error}"));
        assert!(
            text == canonical,
            "{FIXTURE} differs from VmDescription::alvm_v1(); regenerate it from:\n-----BEGIN ALVM V1-----\n{canonical}-----END ALVM V1-----"
        );
        assert_eq!(
            VmDescription::from_json(text.as_bytes()).unwrap(),
            VmDescription::alvm_v1()
        );
    }

    #[test]
    fn native_names_are_the_ir_serialization() {
        for (name, gpr) in GPRS {
            assert_eq!(serde_json::to_value(gpr).unwrap(), json!(name));
        }
        for (name, part) in PARTS {
            assert_eq!(serde_json::to_value(part).unwrap(), json!(name));
        }
    }

    #[test]
    fn versions_and_formats_are_checked_first() {
        let mut value = builtin_value();
        value["minor"] = json!(3);
        let newer = VmDescription::from_json(&encode(&value)).unwrap();
        assert_eq!(newer.minor, 3);
        assert!(newer.to_json().contains("  \"minor\": 3,\n"));

        // A newer minor version that adds a field is refused by name.
        value["isa"]["semantics"] = json!([]);
        let added = VmDescription::from_json(&encode(&value)).unwrap_err();
        assert_eq!(
            (added.pointer.as_str(), added.kind),
            ("/isa/semantics", ErrorKind::UnknownField)
        );

        // A future major version is named as such, before its new fields.
        let mut value = builtin_value();
        value["version"] = json!(2);
        value["dispatch"] = json!({});
        let major = VmDescription::from_json(&encode(&value)).unwrap_err();
        assert_eq!(
            (major.pointer.as_str(), major.kind),
            ("/version", ErrorKind::UnsupportedVersion)
        );
        let mut value = builtin_value();
        value["format"] = json!("aletheia.vm-description.v2");
        let format = VmDescription::from_json(&encode(&value)).unwrap_err();
        assert_eq!(
            (format.pointer.as_str(), format.kind),
            ("/format", ErrorKind::InvalidValue)
        );
        assert!(format.to_string().contains("/format"));
    }

    /// Every value of a JSON tree with its pointer and, for an object member,
    /// its key; in pointer order.
    fn entries(root: &Value) -> Vec<(String, Option<String>, Value)> {
        let mut out = Vec::new();
        let mut stack = vec![(String::new(), None, root)];
        while let Some((pointer, key, value)) = stack.pop() {
            match value {
                Value::Object(map) => {
                    for (name, child) in map {
                        stack.push((member(&pointer, name), Some(name.clone()), child));
                    }
                }
                Value::Array(items) => {
                    for (index, child) in items.iter().enumerate() {
                        stack.push((element(&pointer, index), None, child));
                    }
                }
                _ => {}
            }
            out.push((pointer, key, value.clone()));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn parent(pointer: &str) -> &str {
        &pointer[..pointer.rfind('/').unwrap()]
    }

    struct Case {
        label: String,
        text: Vec<u8>,
        pointer: String,
        kind: ErrorKind,
    }

    fn edited(base: &Value, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut value = base.clone();
        edit(&mut value);
        encode(&value)
    }

    /// Inserts `"deep": <levels nested containers>` as the first member of the
    /// object that starts right after `anchor` in the canonical text.
    fn deep(text: &str, anchor: &str, levels: usize, object: bool) -> Vec<u8> {
        let at = text.find(anchor).unwrap() + anchor.len();
        let nested = if object {
            let outer = levels - 1;
            format!("{}{{}}{}", "{\"a\":".repeat(outer), "}".repeat(outer))
        } else {
            format!("{}{}", "[".repeat(levels), "]".repeat(levels))
        };
        format!("{}\"deep\": {nested}, {}", &text[..at], &text[at..]).into_bytes()
    }

    fn structured_cases() -> Vec<Case> {
        use ErrorKind::*;
        const OPTIONAL: [&str; 10] = [
            "minor",
            "container",
            "endian",
            "lsb",
            "bits",
            "transform",
            "slots",
            "sample_sha256",
            "image_base",
            "aletheia_version",
        ];
        let base = builtin_value();
        let text = builtin_json();
        let all = entries(&base);
        let mut cases = Vec::new();
        let mut push = |label: String, text: Vec<u8>, pointer: String, kind| {
            cases.push(Case {
                label,
                text,
                pointer,
                kind,
            });
        };

        for (pointer, key, value) in &all {
            // Missing field: every required member removed in turn.
            if let Some(key) = key.as_deref().filter(|key| !OPTIONAL.contains(key)) {
                let text = edited(&base, |value| {
                    value
                        .pointer_mut(parent(pointer))
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove(key);
                });
                push(
                    format!("missing {pointer}"),
                    text,
                    pointer.clone(),
                    MissingField,
                );
            }
            // Unknown field: one extra member in every object.
            if value.is_object() {
                let text = edited(&base, |value| {
                    value.pointer_mut(pointer).unwrap()["unexpected"] = json!(true);
                });
                push(
                    format!("unknown in {pointer:?}"),
                    text,
                    format!("{pointer}/unexpected"),
                    UnknownField,
                );
            }
            // Wrong type: every value replaced by another JSON type.
            let replacement = match value {
                Value::String(_) => json!(7),
                Value::Array(_) => json!({}),
                Value::Object(_) => json!([]),
                _ => json!("7"),
            };
            let text = edited(&base, |value| {
                *value.pointer_mut(pointer).unwrap() = replacement;
            });
            push(
                format!("wrong type {pointer:?}"),
                text,
                pointer.clone(),
                WrongType,
            );
        }

        // Out-of-range widths and sizes.
        let opcodes = base["isa"]["opcodes"].as_array().unwrap();
        let mut layouts = vec!["/isa/opcode".to_owned()];
        for (index, opcode) in opcodes.iter().enumerate() {
            for operand in 0..opcode["operands"].as_array().unwrap().len() {
                layouts.push(format!("/isa/opcodes/{index}/operands/{operand}"));
            }
        }
        for layout in &layouts {
            for size in [json!(0), json!(3), json!(16), json!(5_000_000_000u64)] {
                let pointer = format!("{layout}/size");
                let text = edited(&base, |value| *value.pointer_mut(&pointer).unwrap() = size);
                push(format!("size {pointer}"), text, pointer, OutOfRange);
            }
        }
        for (field, values) in [
            ("/isa/opcode/bits", vec![json!(0), json!(9), json!(17)]),
            ("/isa/framing/length", vec![json!(0), json!(65)]),
            ("/state/slots/width", vec![json!(0), json!(12), json!(128)]),
            ("/state/slots/count", vec![json!(0), json!(70_000)]),
            ("/state/slots/stride", vec![json!(2), json!(4097)]),
            ("/isa/container/max_records", vec![json!(0), json!(40_000)]),
        ] {
            for bad in values {
                let text = edited(&base, |value| {
                    let (object, key) = field.rsplit_once('/').unwrap();
                    value.pointer_mut(object).unwrap()[key] = bad;
                });
                push(format!("range {field}"), text, field.to_owned(), OutOfRange);
            }
        }

        // Duplicate opcodes: each later entry takes an earlier entry's value.
        for later in 1..opcodes.len() {
            for earlier in 0..later {
                let pointer = format!("/isa/opcodes/{later}/value");
                let text = edited(&base, |value| {
                    *value.pointer_mut(&pointer).unwrap() =
                        value["isa"]["opcodes"][earlier]["value"].clone();
                });
                push(
                    format!("duplicate {pointer} = {earlier}"),
                    text,
                    pointer,
                    Duplicate,
                );
            }
        }
        for (pointer, bad) in [
            ("/state/registers/1/name", json!("r0")),
            ("/state/registers/3/native", json!("rdx")),
            ("/isa/opcodes/1/operands/1/name", json!("dst")),
        ] {
            let text = edited(&base, |value| *value.pointer_mut(pointer).unwrap() = bad);
            push(
                format!("duplicate {pointer}"),
                text,
                pointer.to_owned(),
                Duplicate,
            );
        }
        for (anchor, insert, pointer) in [
            ("{", "\"format\": \"aletheia.vm-description\", ", "/format"),
            (
                "\"framing\": {",
                "\"kind\": \"fixed\", ",
                "/isa/framing/kind",
            ),
            (
                "\"name\": \"r1\"",
                ", \"name\": \"r1\"",
                "/state/registers/1/name",
            ),
        ] {
            let at = text.find(anchor).unwrap() + anchor.len();
            let doubled = format!("{}{insert}{}", &text[..at], &text[at..]).into_bytes();
            push(
                format!("duplicate key {pointer}"),
                doubled,
                pointer.to_owned(),
                Duplicate,
            );
        }

        // Overlapping fields: onto the opcode byte, then onto the previous
        // operand wherever the moved field still fits the record.
        for (index, opcode) in opcodes.iter().enumerate() {
            let operands = opcode["operands"].as_array().unwrap();
            for (operand, field) in operands.iter().enumerate() {
                let pointer = format!("/isa/opcodes/{index}/operands/{operand}");
                let mut targets = vec![0];
                if operand > 0 {
                    let previous = operands[operand - 1]["offset"].as_u64().unwrap();
                    if previous + field["size"].as_u64().unwrap() <= 4 {
                        targets.push(previous);
                    }
                }
                for target in targets {
                    let text = edited(&base, |value| {
                        value.pointer_mut(&pointer).unwrap()["offset"] = json!(target);
                    });
                    push(
                        format!("overlap {pointer} at {target}"),
                        text,
                        pointer.clone(),
                        Overlap,
                    );
                }
            }
        }

        // Size cap, checked before parsing.
        let pad = |bytes: usize| format!("{text}{}", " ".repeat(bytes - text.len())).into_bytes();
        push(
            "size cap + 1".into(),
            pad(MAX_DESCRIPTION_BYTES + 1),
            String::new(),
            SizeCap,
        );
        push(
            "size cap x2".into(),
            pad(2 * MAX_DESCRIPTION_BYTES),
            String::new(),
            SizeCap,
        );
        let long = edited(&base, |value| {
            value["isa"]["opcodes"][0]["mnemonic"] = json!("m".repeat(MAX_DESCRIPTION_BYTES));
        });
        push("size cap string".into(), long, String::new(), SizeCap);

        // Depth cap: the first value at depth 65 is named, however deep the
        // input goes and before any unknown-field check.
        for (anchor, base_pointer, depth) in [
            ("{", "/deep", 2),
            ("\"origin\": {", "/origin/deep", 3),
            ("\"opcodes\": [\n      {", "/isa/opcodes/0/deep", 5),
            ("\"name\": \"r1\",", "/state/registers/1/deep", 5),
        ] {
            let levels = MAX_JSON_DEPTH + 2 - depth;
            for (object, segment) in [(false, "/0"), (true, "/a")] {
                let pointer = format!(
                    "{base_pointer}{}",
                    segment.repeat(MAX_JSON_DEPTH + 1 - depth)
                );
                for extra in [0, 300] {
                    push(
                        format!("depth {pointer} + {extra}"),
                        deep(&text, anchor, levels + extra, object),
                        pointer.clone(),
                        DepthCap,
                    );
                }
                // One level shallower parses, and the extra member is unknown.
                push(
                    format!("depth boundary {base_pointer}"),
                    deep(&text, anchor, levels - 1, object),
                    base_pointer.to_owned(),
                    UnknownField,
                );
            }
        }

        // Array caps, checked before any entry is read.
        for (pointer, max) in [
            ("/isa/opcodes/1/operands", MAX_OPERANDS),
            ("/state/registers", MAX_REGISTERS),
        ] {
            let text = edited(&base, |value| {
                let items = value.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
                let first = items[0].clone();
                items.resize(max + 1, first);
            });
            push(
                format!("count {pointer}"),
                text,
                pointer.to_owned(),
                CountCap,
            );
        }
        let transforms = edited(&base, |value| {
            value["isa"]["opcode"]["transform"] = json!(vec![
                json!({"op": "xor", "value": "0x0"});
                MAX_TRANSFORMS + 1
            ]);
        });
        push(
            "count transforms".into(),
            transforms,
            "/isa/opcode/transform".into(),
            CountCap,
        );

        // Values, references, and syntax.
        for (pointer, bad, kind) in [
            ("/isa/opcodes/0/value", json!("16"), InvalidValue),
            ("/isa/opcodes/0/value", json!("0x100"), OutOfRange),
            ("/isa/opcodes/0/value", json!("0x100000000"), OutOfRange),
            ("/isa/opcodes/0/mnemonic", json!("unknown"), InvalidValue),
            ("/isa/opcodes/0/mnemonic", json!("mov i"), InvalidValue),
            ("/isa/opcodes/0/format", json!("{nope}"), InvalidReference),
            ("/isa/opcodes/1/format", json!("{pad3}"), InvalidReference),
            ("/isa/opcodes/0/format", json!("{dst"), InvalidValue),
            ("/isa/opcodes/0/format", json!("dst}"), InvalidValue),
            ("/isa/opcodes/0/length", json!(4), InvalidValue),
            (
                "/isa/opcodes/1/operands/2/value",
                json!("0x100"),
                OutOfRange,
            ),
            (
                "/isa/opcodes/0/operands/0/value",
                json!("0x0"),
                InvalidValue,
            ),
            (
                "/isa/opcodes/0/operands/0/kind",
                json!("pointer"),
                InvalidValue,
            ),
            (
                "/isa/opcodes/0/operands/0/name",
                json!("0dst"),
                InvalidValue,
            ),
            (
                "/isa/opcodes/0/operands/0/endian",
                json!("middle"),
                InvalidValue,
            ),
            (
                "/isa/opcode/transform",
                json!([{"op": "xor", "value": "0x100"}]),
                OutOfRange,
            ),
            ("/isa/container/header", json!("414"), InvalidValue),
            ("/state/registers/0/native", json!("rsp"), InvalidValue),
            ("/state/registers/0/native", json!("eax"), InvalidValue),
            ("/state/registers/0/part", json!("low64"), InvalidValue),
            ("/state/slots/base", json!("0xffffffffffffffff"), OutOfRange),
            ("/origin/kind", json!("guessed"), InvalidValue),
            ("/origin/sample_sha256", json!("00"), InvalidValue),
            ("/version", json!(-1), WrongType),
            ("/version", json!(1.5), WrongType),
        ] {
            let text = edited(&base, |value| {
                let (object, key) = pointer.rsplit_once('/').unwrap();
                value.pointer_mut(object).unwrap()[key] = bad;
            });
            let pointer = if pointer.ends_with("/transform") {
                format!("{pointer}/0/value")
            } else {
                pointer.to_owned()
            };
            push(format!("value {pointer}"), text, pointer, kind);
        }
        let without_slots = edited(&base, |value| {
            value["state"].as_object_mut().unwrap().remove("slots");
        });
        push(
            "slot operand without slots".into(),
            without_slots,
            "/isa/opcodes/6/operands/1/kind".into(),
            InvalidReference,
        );
        let missing_value = edited(&base, |value| {
            value["isa"]["opcodes"][1]["operands"][2]
                .as_object_mut()
                .unwrap()
                .remove("value");
        });
        push(
            "reserved without value".into(),
            missing_value,
            "/isa/opcodes/1/operands/2/value".into(),
            MissingField,
        );
        for (label, bad, pointer) in [
            ("trailing", format!("{text}x"), ""),
            (
                "no value",
                text.replacen("\"aletheia.vm-description\"", "", 1),
                "/format",
            ),
            ("empty", String::new(), ""),
        ] {
            push(
                format!("syntax {label}"),
                bad.into_bytes(),
                pointer.to_owned(),
                Syntax,
            );
        }
        let mut invalid_utf8 = text.clone().into_bytes();
        let at = text.find("\"movi\"").unwrap() + 2;
        invalid_utf8[at] = 0xff;
        push(
            "syntax utf-8".into(),
            invalid_utf8,
            "/isa/opcodes/0/mnemonic".into(),
            Syntax,
        );
        cases
    }

    #[test]
    fn structured_invalid_descriptions_name_their_json_pointer() {
        let cases = structured_cases();
        let mut per_kind = BTreeMap::new();
        for case in &cases {
            let rejected = VmDescription::from_json(&case.text)
                .err()
                .unwrap_or_else(|| panic!("{}: accepted", case.label));
            assert_eq!(
                (rejected.pointer.as_str(), rejected.kind),
                (case.pointer.as_str(), case.kind),
                "{}: {}",
                case.label,
                rejected.reason
            );
            assert!(!rejected.reason.is_empty(), "{}", case.label);
            *per_kind.entry(format!("{:?}", case.kind)).or_insert(0usize) += 1;
        }
        for required in [
            "MissingField",
            "UnknownField",
            "WrongType",
            "OutOfRange",
            "Duplicate",
            "Overlap",
            "SizeCap",
            "DepthCap",
        ] {
            assert!(
                per_kind.get(required).copied().unwrap_or(0) >= 3,
                "{required}: {per_kind:?}"
            );
        }
        assert!(cases.len() >= 200 && per_kind.len() >= 8, "{per_kind:?}");
        println!(
            "{} invalid descriptions rejected: {per_kind:?}",
            cases.len()
        );

        // The boundary itself is accepted.
        let text = builtin_json();
        let exact = format!("{text}{}", " ".repeat(MAX_DESCRIPTION_BYTES - text.len()));
        assert_eq!(exact.len(), MAX_DESCRIPTION_BYTES);
        assert!(VmDescription::from_json(exact.as_bytes()).is_ok());
    }

    #[test]
    fn pointers_escape_keys_and_layouts_reject_shared_bits() {
        let mut value = builtin_value();
        value["isa"]["a/b~c"] = json!(1);
        let escaped = VmDescription::from_json(&encode(&value)).unwrap_err();
        assert_eq!(escaped.pointer, "/isa/a~1b~0c");

        // Two nibbles of one byte: disjoint bits are accepted and a shared bit
        // is an overlap.
        let mut description = VmDescription::alvm_v1();
        let operands = &mut description.isa.opcodes[1].operands;
        operands[0].field = FieldLayout {
            lsb: Some(0),
            bits: Some(4),
            ..FieldLayout::new(1, 1)
        };
        operands[1].field = FieldLayout {
            lsb: Some(4),
            bits: Some(4),
            ..FieldLayout::new(1, 1)
        };
        description.validate().unwrap();
        description.isa.opcodes[1].operands[1].field.lsb = Some(3);
        let shared = description.validate().unwrap_err();
        assert_eq!(
            (shared.pointer.as_str(), shared.kind),
            ("/isa/opcodes/1/operands/1", ErrorKind::Overlap)
        );

        // Big-endian bits 8..16 of bytes 2..4 are byte 2, which src also reads.
        let big = FieldLayout {
            endian: Some(Endian::Big),
            lsb: Some(8),
            bits: Some(8),
            ..FieldLayout::new(2, 2)
        };
        let mut description = VmDescription::alvm_v1();
        description.isa.opcodes[1].operands[0].field = big.clone();
        let shared = description.validate().unwrap_err();
        assert_eq!(
            (shared.pointer.as_str(), shared.kind),
            ("/isa/opcodes/1/operands/1", ErrorKind::Overlap)
        );
        assert_eq!(big.extract(&[0, 0, 0xab, 0xcd]), Some(0xab));
        assert_eq!(big.extract(&[0, 0, 0xab]), None);
    }

    #[test]
    fn high_byte_parts_exist_only_on_the_legacy_registers() {
        // Registers 0 to 2 are rax, rcx, and rdx; register 3 takes each other
        // native register in turn.
        for (name, gpr) in GPRS {
            if matches!(gpr, Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::Rsp) {
                continue;
            }
            let mut value = builtin_value();
            value["state"]["registers"][3]["native"] = json!(name);
            value["state"]["registers"][3]["part"] = json!("high8");
            let result = VmDescription::from_json(&encode(&value));
            if gpr == Gpr::Rbx {
                let parsed = result.unwrap();
                assert_eq!(parsed.state.registers[3].part, RegisterPart::High8);
            } else {
                let error = result.expect_err(name);
                assert_eq!(
                    (error.pointer.as_str(), error.kind),
                    ("/state/registers/3/part", ErrorKind::InvalidValue),
                    "{name}: {}",
                    error.reason
                );
            }
        }
        for index in 0..3 {
            let mut value = builtin_value();
            value["state"]["registers"][index]["part"] = json!("high8");
            assert!(
                VmDescription::from_json(&encode(&value)).is_ok(),
                "register {index}"
            );
        }
        // A description built by hand is held to the same rule.
        let mut description = VmDescription::alvm_v1();
        description.state.registers[3].part = RegisterPart::High8;
        let error = description.validate().unwrap_err();
        assert_eq!(
            (error.pointer.as_str(), error.kind),
            ("/state/registers/3/part", ErrorKind::InvalidValue)
        );
        for part in ["low8", "low16", "low32", "full64"] {
            let mut value = builtin_value();
            value["state"]["registers"][3]["native"] = json!("r15");
            value["state"]["registers"][3]["part"] = json!(part);
            assert!(VmDescription::from_json(&encode(&value)).is_ok(), "{part}");
        }
    }

    #[test]
    fn spelled_out_defaults_serialize_like_omitted_ones() {
        let text = builtin_json();
        let mut value = builtin_value();
        value["minor"] = json!(0);
        let opcode = &mut value["isa"]["opcode"];
        opcode["endian"] = json!("little");
        opcode["lsb"] = json!(0);
        opcode["bits"] = json!(8);
        opcode["transform"] = json!([]);
        // movi: a one-byte register field and a two-byte immediate.
        let operands = &mut value["isa"]["opcodes"][0]["operands"];
        // One byte reads the same in either byte order.
        operands[0]["endian"] = json!("big");
        operands[0]["bits"] = json!(8);
        operands[1]["endian"] = json!("little");
        operands[1]["lsb"] = json!(0);
        operands[1]["bits"] = json!(16);
        operands[1]["transform"] = json!([
            {"op": "xor", "value": "0x0"},
            {"op": "add", "value": "0x0"},
            {"op": "sub", "value": "0x0"},
        ]);
        // An lsb with the remaining width spelled out.
        let mut nibble = value.clone();
        nibble["isa"]["opcodes"][0]["operands"][1]["lsb"] = json!(4);
        nibble["isa"]["opcodes"][0]["operands"][1]["bits"] = json!(12);
        let spelled = encode(&value);
        assert_ne!(spelled, text.as_bytes());
        let parsed = VmDescription::from_json(&spelled).unwrap();
        assert_eq!(parsed, VmDescription::alvm_v1());
        assert_eq!(parsed.to_json(), text);
        // Parsing stores the canonical form itself.
        let layout =
            |field: &FieldLayout| (field.endian, field.lsb, field.bits, field.transform.len());
        let movi = &parsed.isa.opcodes[0].operands;
        for field in [&parsed.isa.opcode, &movi[0].field, &movi[1].field] {
            assert_eq!(layout(field), (None, None, None, 0));
        }

        let mut implicit = nibble.clone();
        let immediate = implicit["isa"]["opcodes"][0]["operands"][1]
            .as_object_mut()
            .unwrap();
        immediate.remove("bits");
        let nibble = VmDescription::from_json(&encode(&nibble)).unwrap();
        let implicit = VmDescription::from_json(&encode(&implicit)).unwrap();
        assert_eq!(nibble, implicit);
        assert_eq!(nibble.to_json(), implicit.to_json());
        assert!(!nibble.to_json().contains("\"bits\""));

        // A description built by hand serializes the same way.
        let mut description = VmDescription::alvm_v1();
        description.isa.opcode.endian = Some(Endian::Little);
        description.isa.opcode.lsb = Some(0);
        description.isa.opcode.bits = Some(8);
        description.isa.opcodes[0].operands[1].field.transform = vec![Transform {
            op: TransformOp::Xor,
            value: 0,
        }];
        assert_eq!(description.to_json(), text);
        // Equality is by what a layout reads, before and after canonical form.
        assert_eq!(description, VmDescription::alvm_v1());
        description.canonicalize();
        assert_eq!(layout(&description.isa.opcode), (None, None, None, 0));
        assert_eq!(
            layout(&description.isa.opcodes[0].operands[1].field),
            (None, None, None, 0)
        );
        assert_eq!(description, VmDescription::alvm_v1());
        let word = FieldLayout::new(2, 2);
        for differs in [
            FieldLayout {
                endian: Some(Endian::Big),
                ..word.clone()
            },
            FieldLayout {
                lsb: Some(1),
                ..word.clone()
            },
            FieldLayout {
                bits: Some(15),
                ..word.clone()
            },
            FieldLayout {
                transform: vec![Transform {
                    op: TransformOp::Sub,
                    value: 1,
                }],
                ..word.clone()
            },
            FieldLayout::new(2, 4),
            FieldLayout::new(1, 2),
        ] {
            assert_ne!(differs, word, "{differs:?}");
        }
        let byte = FieldLayout::new(1, 1);
        let big_byte = FieldLayout {
            endian: Some(Endian::Big),
            ..byte.clone()
        };
        assert_eq!(big_byte, byte);
        assert_eq!(big_byte.extract(&[0, 0xa5, 0]), byte.extract(&[0, 0xa5, 0]));

        // Anything that changes decoding is kept.
        let mut description = VmDescription::alvm_v1();
        description.isa.opcodes[0].operands[1].field.endian = Some(Endian::Big);
        description.isa.opcodes[0].operands[1].field.transform = vec![Transform {
            op: TransformOp::Add,
            value: 1,
        }];
        description.isa.opcode.bits = Some(7);
        description.validate().unwrap();
        let text = description.to_json();
        assert!(text.contains("\"endian\": \"big\""), "{text}");
        assert!(text.contains("\"op\": \"add\""), "{text}");
        assert!(text.contains("\"bits\": 7"), "{text}");
        assert_eq!(
            VmDescription::from_json(text.as_bytes()).unwrap(),
            description
        );
    }

    #[test]
    fn oversized_json_containers_stop_the_parse() {
        let text = builtin_json();
        let anchor = "\"origin\": {";
        let at = text.find(anchor).unwrap() + anchor.len();
        let with = |member: &str| format!("{}\"deep\": {member}, {}", &text[..at], &text[at..]);
        let rejected =
            |member: &str| VmDescription::from_json(with(member).as_bytes()).unwrap_err();

        // One entry past the limit, found while parsing and before the
        // unknown member around it is noticed.
        assert_eq!(MAX_JSON_ITEMS, MAX_OPCODES);
        let long = format!("[{}0]", "0,".repeat(MAX_JSON_ITEMS));
        let error = rejected(&long);
        assert_eq!(
            (error.pointer.as_str(), error.kind),
            ("/origin/deep", ErrorKind::CountCap),
            "{}",
            error.reason
        );
        let nested = format!("[[{}0]]", "0,".repeat(MAX_JSON_ITEMS));
        let error = rejected(&nested);
        assert_eq!(
            (error.pointer.as_str(), error.kind),
            ("/origin/deep/0", ErrorKind::CountCap)
        );
        // At the limit the array parses, and the member is unknown.
        let error = rejected(&format!("[{}0]", "0,".repeat(MAX_JSON_ITEMS - 1)));
        assert_eq!(
            (error.pointer.as_str(), error.kind),
            ("/origin/deep", ErrorKind::UnknownField)
        );

        let members = |count: usize| {
            let members: Vec<String> = (0..count).map(|key| format!("\"k{key}\": 0")).collect();
            format!("{{{}}}", members.join(", "))
        };
        let error = rejected(&members(MAX_JSON_MEMBERS + 1));
        assert_eq!(
            (error.pointer.as_str(), error.kind),
            ("/origin/deep", ErrorKind::CountCap),
            "{}",
            error.reason
        );
        let error = rejected(&members(MAX_JSON_MEMBERS));
        assert_eq!(
            (error.pointer.as_str(), error.kind),
            ("/origin/deep", ErrorKind::UnknownField)
        );
    }

    #[test]
    fn json_byte_mutations_never_panic() {
        let pretty = builtin_json();
        let compact = String::from_utf8(encode(&builtin_value())).unwrap();
        let container = crate::fixture_vm::reference_fixture();
        let start = std::time::Instant::now();
        let (mut accepted, mut rejected) = (0, 0);
        for (seed, state) in [(&pretty, 0x7e1e_0001u64), (&compact, 0x7e1e_0002)] {
            for (case, bytes) in mutations::byte_mutations(seed.as_bytes(), 1024, state).enumerate()
            {
                let label = format!("state {state:#x}, case {case}");
                match VmDescription::from_json(&bytes) {
                    Ok(description) => {
                        accepted += 1;
                        description.validate().expect(&label);
                        let text = description.to_json();
                        assert_eq!(
                            VmDescription::from_json(text.as_bytes()).as_ref(),
                            Ok(&description),
                            "{label}"
                        );
                        let decoder = Decoder::new(&description).expect(&label);
                        let _ = decoder.decode_container(
                            &container,
                            DecodeLimits::default(),
                            Cancellation::NEVER,
                        );
                        decoder
                            .decode(&container, DecodeLimits::default(), Cancellation::NEVER)
                            .expect(&label);
                    }
                    Err(error) => {
                        rejected += 1;
                        assert!(
                            error.pointer.is_empty() || error.pointer.starts_with('/'),
                            "{label}: {error:?}"
                        );
                        assert!(!error.reason.is_empty(), "{label}");
                    }
                }
            }
        }
        assert!(
            accepted > 0 && rejected > 0,
            "{accepted} accepted, {rejected} rejected"
        );
        println!(
            "2048 description JSON mutations: {accepted} accepted, {rejected} rejected in {:?}",
            start.elapsed()
        );
    }
}
