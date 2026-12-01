//! `.altrace` v1 framing and shared encodings (T08 §4.3).
//!
//! A trace is `MAGIC`, a little-endian `u32` header length, a JSON [`Header`]
//! of at most [`MAX_HEADER_BYTES`], then chunks laid out as
//! `tag [u8; 4] | flags u32 | len u32 | crc32 u32 | payload`. The CRC-32
//! (IEEE 802.3, the zlib and PNG polynomial) covers the tag, flags and length
//! fields followed by the payload. Flag bit 0 marks a chunk critical; the other
//! bits are reserved and must be zero in v1.
//!
//! This module also holds the value encodings every chunk shares: addresses
//! as `0x`-prefixed hex strings ([`hex`]), SHA-256 digests as 64 lowercase hex
//! digits ([`Sha256Digest`]), and open string enums that keep values from a
//! newer minor version as `Other` instead of rejecting the record.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// File magic: the registered prefix `ALTT` (master plan C10), format
/// generation 1, then CR LF NUL so text-mode transfers are caught.
pub const MAGIC: [u8; 8] = *b"ALTT\x01\r\n\0";
/// The four-byte prefix that sniffers compare (C10 registry).
pub const PREFIX: [u8; 4] = *b"ALTT";
/// Byte 4 of [`MAGIC`].
pub const FORMAT_GENERATION: u8 = 1;
pub const SCHEMA_MAJOR: u16 = 1;
pub const SCHEMA_MINOR: u16 = 0;

/// Magic plus the header-length field.
pub const PREAMBLE_BYTES: usize = 12;
pub const MAX_HEADER_BYTES: usize = 256 * 1024;
/// `tag | flags | len | crc32`.
pub const CHUNK_HEADER_BYTES: usize = 16;
/// Largest chunk payload a reader accepts; larger lengths are corruption.
pub const MAX_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
/// Largest `END ` payload.
pub const MAX_END_BYTES: u32 = 256 * 1024;
/// The writer closes a chunk before its payload would pass this size.
pub const CHUNK_TARGET_BYTES: usize = 1024 * 1024;
pub const FLAG_CRITICAL: u32 = 1;
/// Entries per list in the header, statement and other bounded vectors.
pub const MAX_LIST_ENTRIES: usize = 4096;

pub const MIB: u64 = 1024 * 1024;

/// True when `bytes` starts with the `.altrace` prefix. Like
/// `recovered::is_artifact`, this sniffs four bytes only.
pub fn is_trace(bytes: &[u8]) -> bool {
    bytes.starts_with(&PREFIX)
}

/// A four-byte chunk tag.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tag(pub [u8; 4]);

impl Tag {
    pub const MODS: Self = Self(*b"MODS");
    pub const THRD: Self = Self(*b"THRD");
    pub const EVNT: Self = Self(*b"EVNT");
    pub const COVR: Self = Self(*b"COVR");
    pub const STEP: Self = Self(*b"STEP");
    pub const BLOB: Self = Self(*b"BLOB");
    pub const INST: Self = Self(*b"INST");
    pub const DIAG: Self = Self(*b"DIAG");
    pub const END: Self = Self(*b"END ");

    /// Data chunks in the order the writer emits them; `END ` follows.
    pub const DATA: [Self; 8] = [
        Self::MODS,
        Self::THRD,
        Self::EVNT,
        Self::COVR,
        Self::STEP,
        Self::BLOB,
        Self::INST,
        Self::DIAG,
    ];

    pub fn is_known(self) -> bool {
        self == Self::END || Self::DATA.contains(&self)
    }

    /// The flags the v1 writer sets. `STEP`, `BLOB`, `INST` and `DIAG` are
    /// non-critical; a reader that knows a tag decodes it whatever its flags.
    pub fn v1_flags(self) -> u32 {
        if matches!(self, Self::STEP | Self::BLOB | Self::INST | Self::DIAG) {
            0
        } else {
            FLAG_CRITICAL
        }
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.escape_ascii())
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag(\"{self}\")")
    }
}

impl Serialize for Tag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                0xEDB8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};

/// Streaming CRC-32 (reflected polynomial `0xEDB88320`, initial value and
/// final XOR `0xFFFFFFFF`), the CRC zlib and PNG use.
#[derive(Debug, Clone, Copy)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub const fn new() -> Self {
        Self { state: u32::MAX }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state =
                CRC_TABLE[((self.state ^ u32::from(byte)) & 0xFF) as usize] ^ (self.state >> 8);
        }
    }

    pub const fn finish(self) -> u32 {
        !self.state
    }
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(bytes);
    crc.finish()
}

/// The CRC stored in a chunk header: over `tag | flags | len | payload`.
pub fn chunk_crc(tag: Tag, flags: u32, payload: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(&tag.0);
    crc.update(&flags.to_le_bytes());
    crc.update(&(payload.len() as u32).to_le_bytes());
    crc.update(payload);
    crc.finish()
}

/// Budgets the writer and the reader enforce independently. The reader never
/// takes them from the header (master plan C9). Values above [`Limits::HARD`]
/// are clamped to it; only the file size and the decoded-memory budget may be
/// raised above their defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// Whole file. 512 MiB by default, 2 GiB hard.
    pub file_bytes: u64,
    pub modules: usize,
    pub threads: usize,
    pub events: usize,
    /// One JSON line in `MODS`, `THRD`, `EVNT`, `INST` or `DIAG`.
    pub record_bytes: usize,
    /// Paths, names, type names and other short strings.
    pub string_bytes: usize,
    /// Decoded argument text, which may come from a `UNICODE_STRING`.
    pub unicode_string_bytes: usize,
    /// Distinct blobs. Not in T08 §4.3; chosen as 64 MiB of 256-byte previews.
    pub blobs: usize,
    pub blob_bytes: usize,
    pub blob_total_bytes: u64,
    pub coverage_records: usize,
    pub step_records: usize,
    /// Not in T08 §4.3; chosen to match the event budget.
    pub instrumentation_records: usize,
    /// Not in T08 §4.3; chosen to match the event budget.
    pub diagnostic_records: usize,
    /// Chunks in a file, `END ` included, and so entries in the reader's chunk
    /// table. Not in T08 §4.3; the writer's 1 MiB chunks need about 2,200 at
    /// the 2 GiB hard cap, so the rest is room for [`flush`] calls.
    ///
    /// [`flush`]: super::writer::Writer::flush
    pub chunks: usize,
    /// Every record the reader keeps, each measured as the inline size of its
    /// type plus the bytes of the strings and lists it owns. It
    /// bounds the reader's memory, which JSON lines can otherwise make several
    /// times the file size. Not in T08 §4.3 and not a property of the file:
    /// this writer enforces it so its output loads in full under the same
    /// limits. 1 GiB by default, 4 GiB hard.
    pub decoded_bytes: u64,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        file_bytes: 512 * MIB,
        modules: 4096,
        threads: 4096,
        events: 1_000_000,
        record_bytes: 64 * 1024,
        string_bytes: 520,
        unicode_string_bytes: 2048,
        blobs: 262_144,
        blob_bytes: 4096,
        blob_total_bytes: 64 * MIB,
        coverage_records: 4_000_000,
        step_records: 1_000_000,
        instrumentation_records: 1_000_000,
        diagnostic_records: 1_000_000,
        chunks: 65_536,
        decoded_bytes: 1024 * MIB,
    };

    /// Only the file size and the decoded-memory budget may be raised above
    /// their defaults.
    pub const HARD: Self = Self {
        file_bytes: 2048 * MIB,
        decoded_bytes: 4096 * MIB,
        ..Self::DEFAULT
    };

    pub fn clamped(self) -> Self {
        let hard = Self::HARD;
        Self {
            file_bytes: self.file_bytes.min(hard.file_bytes),
            modules: self.modules.min(hard.modules),
            threads: self.threads.min(hard.threads),
            events: self.events.min(hard.events),
            record_bytes: self.record_bytes.min(hard.record_bytes),
            string_bytes: self.string_bytes.min(hard.string_bytes),
            unicode_string_bytes: self.unicode_string_bytes.min(hard.unicode_string_bytes),
            blobs: self.blobs.min(hard.blobs),
            blob_bytes: self.blob_bytes.min(hard.blob_bytes),
            blob_total_bytes: self.blob_total_bytes.min(hard.blob_total_bytes),
            coverage_records: self.coverage_records.min(hard.coverage_records),
            step_records: self.step_records.min(hard.step_records),
            instrumentation_records: self
                .instrumentation_records
                .min(hard.instrumentation_records),
            diagnostic_records: self.diagnostic_records.min(hard.diagnostic_records),
            chunks: self.chunks.min(hard.chunks),
            decoded_bytes: self.decoded_bytes.min(hard.decoded_bytes),
        }
    }

    pub(crate) fn value(&self, kind: LimitKind) -> u64 {
        match kind {
            LimitKind::FileBytes => self.file_bytes,
            LimitKind::HeaderBytes => MAX_HEADER_BYTES as u64,
            LimitKind::EndBytes => u64::from(MAX_END_BYTES),
            LimitKind::Modules => self.modules as u64,
            LimitKind::Threads => self.threads as u64,
            LimitKind::Events => self.events as u64,
            LimitKind::RecordBytes => self.record_bytes as u64,
            LimitKind::Blobs => self.blobs as u64,
            LimitKind::BlobBytes => self.blob_bytes as u64,
            LimitKind::BlobTotalBytes => self.blob_total_bytes,
            LimitKind::CoverageRecords => self.coverage_records as u64,
            LimitKind::StepRecords => self.step_records as u64,
            LimitKind::InstrumentationRecords => self.instrumentation_records as u64,
            LimitKind::DiagnosticRecords => self.diagnostic_records as u64,
            LimitKind::Chunks => self.chunks as u64,
            LimitKind::DecodedBytes => self.decoded_bytes,
        }
    }
}

/// Bytes a value owns outside its inline size: string and list contents,
/// without allocator overhead or spare capacity. Lengths, not capacities, so a
/// record measures the same before writing and after reading.
pub(crate) trait HeapBytes {
    fn heap_bytes(&self) -> usize;
}

impl HeapBytes for String {
    fn heap_bytes(&self) -> usize {
        self.len()
    }
}

impl HeapBytes for u8 {
    fn heap_bytes(&self) -> usize {
        0
    }
}

impl<T: HeapBytes> HeapBytes for Option<T> {
    fn heap_bytes(&self) -> usize {
        self.as_ref().map_or(0, HeapBytes::heap_bytes)
    }
}

impl<T: HeapBytes> HeapBytes for Vec<T> {
    fn heap_bytes(&self) -> usize {
        self.len() * std::mem::size_of::<T>()
            + self.iter().map(HeapBytes::heap_bytes).sum::<usize>()
    }
}

/// The measure [`Limits::decoded_bytes`] budgets: the inline size of the
/// record's type plus what it owns ([`HeapBytes`]).
pub(crate) fn decoded_bytes<T: HeapBytes>(record: &T) -> u64 {
    (std::mem::size_of::<T>() + record.heap_bytes()) as u64
}

/// The same measure for one blob of `len` bytes, kept under its digest.
pub(crate) fn blob_decoded_bytes(len: usize) -> u64 {
    (std::mem::size_of::<(Sha256Digest, Vec<u8>)>() + len) as u64
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A budget that can stop a record from being written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    FileBytes,
    HeaderBytes,
    EndBytes,
    Modules,
    Threads,
    Events,
    RecordBytes,
    Blobs,
    BlobBytes,
    BlobTotalBytes,
    CoverageRecords,
    StepRecords,
    InstrumentationRecords,
    DiagnosticRecords,
    Chunks,
    DecodedBytes,
}

impl LimitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FileBytes => "file_bytes",
            Self::HeaderBytes => "header_bytes",
            Self::EndBytes => "end_bytes",
            Self::Modules => "modules",
            Self::Threads => "threads",
            Self::Events => "events",
            Self::RecordBytes => "record_bytes",
            Self::Blobs => "blobs",
            Self::BlobBytes => "blob_bytes",
            Self::BlobTotalBytes => "blob_total_bytes",
            Self::CoverageRecords => "coverage_records",
            Self::StepRecords => "step_records",
            Self::InstrumentationRecords => "instrumentation_records",
            Self::DiagnosticRecords => "diagnostic_records",
            Self::Chunks => "chunks",
            Self::DecodedBytes => "decoded_bytes",
        }
    }
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why one record failed its bounds check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldError {
    #[error("{field} is {len} bytes, over the limit of {limit}")]
    TooLong {
        field: &'static str,
        len: usize,
        limit: usize,
    },
    #[error("{field} has {count} entries, over the limit of {limit}")]
    TooMany {
        field: &'static str,
        count: usize,
        limit: usize,
    },
    #[error("{field} is {value}, outside {min}..={max}")]
    OutOfRange {
        field: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
    #[error("{field}: {reason}")]
    Invalid {
        field: &'static str,
        reason: &'static str,
    },
}

pub(crate) fn check_text(field: &'static str, text: &str, limit: usize) -> Result<(), FieldError> {
    if text.len() > limit {
        return Err(FieldError::TooLong {
            field,
            len: text.len(),
            limit,
        });
    }
    Ok(())
}

pub(crate) fn check_count(
    field: &'static str,
    count: usize,
    limit: usize,
) -> Result<(), FieldError> {
    if count > limit {
        return Err(FieldError::TooMany {
            field,
            count,
            limit,
        });
    }
    Ok(())
}

pub(crate) fn check_range(
    field: &'static str,
    value: u64,
    min: u64,
    max: u64,
) -> Result<(), FieldError> {
    if !(min..=max).contains(&value) {
        return Err(FieldError::OutOfRange {
            field,
            value,
            min,
            max,
        });
    }
    Ok(())
}

/// `u64` values as `0x`-prefixed lowercase hex strings, so addresses above
/// 2^53 survive JSON consumers that read numbers as doubles. Readers accept
/// 1 to 16 digits of either case.
pub mod hex {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn format(value: u64) -> String {
        format!("{value:#x}")
    }

    pub fn parse(text: &str) -> Option<u64> {
        let digits = text.strip_prefix("0x")?;
        if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        u64::from_str_radix(digits, 16).ok()
    }

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{value:#x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse(&text).ok_or_else(|| D::Error::custom("expected 0x followed by 1 to 16 hex digits"))
    }

    pub mod option {
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(
            value: &Option<u64>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(value) => super::serialize(value, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<u64>, D::Error> {
            #[derive(Deserialize)]
            struct Wrapped(#[serde(with = "super")] u64);
            Ok(Option::<Wrapped>::deserialize(deserializer)?.map(|Wrapped(value)| value))
        }
    }
}

/// A SHA-256 digest, written as 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    pub fn of(bytes: &[u8]) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(bytes).into())
    }

    /// Exactly 64 lowercase hex digits.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (slot, pair) in out.iter_mut().zip(pairs) {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            };
            *slot = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Some(Self(out))
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text)
            .ok_or_else(|| serde::de::Error::custom("expected 64 lowercase hex digits"))
    }
}

/// A string enum that reads unknown values as `Other` (a newer minor version)
/// instead of rejecting the record. Validators bound `Other` by the string
/// limit.
macro_rules! open_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $text:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(from = "String", into = "String")]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A value this reader does not know, kept verbatim.
            Other(String),
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $( Self::$variant => $text, )+
                    Self::Other(text) => text,
                }
            }
        }

        impl From<String> for $name {
            fn from(text: String) -> Self {
                match text.as_str() {
                    $( $text => Self::$variant, )+
                    _ => Self::Other(text),
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                match value {
                    $name::Other(text) => text,
                    known => known.as_str().to_owned(),
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.as_str().escape_debug())
            }
        }

        impl $crate::trace::format::HeapBytes for $name {
            fn heap_bytes(&self) -> usize {
                match self {
                    Self::Other(text) => text.len(),
                    _ => 0,
                }
            }
        }
    };
}
pub(crate) use open_enum;

open_enum! {
    /// Who recorded the trace (T08 §4.3 `producer.backend`).
    pub enum Backend {
        DebugApi = "debug-api",
        IrEmulator = "ir-emulator",
        DrcovImport = "drcov-import",
        TtdImport = "ttd-import",
        Hv = "hv",
    }
}

open_enum! {
    /// Where the sample ran (T08 §4.1).
    pub enum Isolation {
        DisposableSandbox = "disposable-sandbox",
        AnalystVm = "analyst-vm",
        ThisMachine = "this-machine",
    }
}

open_enum! {
    pub enum Machine {
        X86 = "x86",
        X64 = "x64",
        Arm64 = "arm64",
    }
}

open_enum! {
    /// Anti-anti-debug profile (T08 §4.6).
    pub enum CloakProfile {
        Off = "off",
        Basic = "basic",
        Standard = "standard",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schema {
    pub major: u16,
    pub minor: u16,
}

impl Schema {
    pub const V1: Self = Self {
        major: SCHEMA_MAJOR,
        minor: SCHEMA_MINOR,
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Producer {
    pub name: String,
    pub version: String,
    pub backend: Backend,
}

/// The analyzed sample. `name` is reported by the producer and untrusted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<Machine>,
}

/// Where the run happened. Every string comes from the guest or provider and
/// is untrusted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<Isolation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accelerator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_label: Option<String>,
}

/// The producer's run budgets, as configured. Informational: they are not
/// the reader's [`Limits`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budgets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_clock_ms: Option<u64>,
}

/// The JSON header after the magic. Unknown fields from a newer minor version
/// are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub schema: Schema,
    pub producer: Producer,
    #[serde(default)]
    pub subject: Subject,
    #[serde(default)]
    pub environment: Environment,
    #[serde(default)]
    pub budgets: Budgets,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloak: Option<CloakProfile>,
}

impl Header {
    pub fn new(producer: Producer, subject: Subject) -> Self {
        Self {
            schema: Schema::V1,
            producer,
            subject,
            environment: Environment::default(),
            budgets: Budgets::default(),
            cloak: None,
        }
    }

    pub(crate) fn validate(&self, limits: &Limits) -> Result<(), FieldError> {
        let limit = limits.string_bytes;
        check_text("producer.name", &self.producer.name, limit)?;
        check_text("producer.version", &self.producer.version, limit)?;
        check_text("producer.backend", self.producer.backend.as_str(), limit)?;
        let optional = [
            ("subject.name", self.subject.name.as_deref()),
            (
                "subject.machine",
                self.subject.machine.as_ref().map(Machine::as_str),
            ),
            (
                "environment.windows_build",
                self.environment.windows_build.as_deref(),
            ),
            ("environment.provider", self.environment.provider.as_deref()),
            (
                "environment.isolation",
                self.environment.isolation.as_ref().map(Isolation::as_str),
            ),
            (
                "environment.accelerator",
                self.environment.accelerator.as_deref(),
            ),
            (
                "environment.snapshot_label",
                self.environment.snapshot_label.as_deref(),
            ),
            ("cloak", self.cloak.as_ref().map(CloakProfile::as_str)),
        ];
        for (field, text) in optional {
            if let Some(text) = text {
                check_text(field, text, limit)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_published_check_values() {
        // CRC-32/ISO-HDLC check value from the CRC catalogue, plus zlib results.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
        assert_eq!(crc32(&[0u8; 32]), 0x190A_55AD);
        assert_eq!(crc32(&[0xFFu8; 32]), 0xFF6C_AB0B);
    }

    #[test]
    fn crc32_streams_across_splits() {
        let data = b"The quick brown fox jumps over the lazy dog";
        for split in 0..=data.len() {
            let mut crc = Crc32::new();
            crc.update(&data[..split]);
            crc.update(&data[split..]);
            assert_eq!(crc.finish(), 0x414F_A339, "split at {split}");
        }
    }

    #[test]
    fn chunk_crc_covers_tag_flags_length_and_payload() {
        let mut framed = b"EVNT".to_vec();
        framed.extend_from_slice(&1u32.to_le_bytes());
        framed.extend_from_slice(&3u32.to_le_bytes());
        framed.extend_from_slice(b"abc");
        assert_eq!(chunk_crc(Tag::EVNT, 1, b"abc"), crc32(&framed));
        assert_ne!(
            chunk_crc(Tag::EVNT, 0, b"abc"),
            chunk_crc(Tag::EVNT, 1, b"abc")
        );
        assert_ne!(
            chunk_crc(Tag::MODS, 1, b"abc"),
            chunk_crc(Tag::EVNT, 1, b"abc")
        );
    }

    #[test]
    fn limits_pin_section_4_3_budgets() {
        let limits = Limits::default();
        assert_eq!(limits.file_bytes, 512 * 1024 * 1024);
        assert_eq!(Limits::HARD.file_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!((limits.modules, limits.threads), (4096, 4096));
        assert_eq!(limits.events, 1_000_000);
        assert_eq!(limits.record_bytes, 64 * 1024);
        assert_eq!(limits.string_bytes, 520);
        assert_eq!(limits.unicode_string_bytes, 2048);
        assert_eq!(limits.blob_bytes, 4096);
        assert_eq!(limits.blob_total_bytes, 64 * 1024 * 1024);
        assert_eq!(limits.coverage_records, 4_000_000);
        assert_eq!(limits.step_records, 1_000_000);
        assert_eq!(MAX_HEADER_BYTES, 256 * 1024);
        // Chosen here, not in §4.3.
        assert_eq!(limits.chunks, 65_536);
        assert_eq!(limits.decoded_bytes, 1024 * 1024 * 1024);
        assert_eq!(Limits::HARD.decoded_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(Limits::HARD.chunks, 65_536);

        let raised = Limits {
            file_bytes: u64::MAX,
            events: usize::MAX,
            string_bytes: 1 << 20,
            chunks: usize::MAX,
            decoded_bytes: u64::MAX,
            ..Limits::default()
        }
        .clamped();
        assert_eq!(raised.file_bytes, Limits::HARD.file_bytes);
        assert_eq!(raised.events, 1_000_000);
        assert_eq!(raised.string_bytes, 520);
        assert_eq!(raised.chunks, 65_536);
        assert_eq!(raised.decoded_bytes, 4 * 1024 * 1024 * 1024);
        let lowered = Limits {
            events: 3,
            chunks: 2,
            decoded_bytes: 10,
            ..Limits::default()
        };
        assert_eq!(lowered.clamped(), lowered);
    }

    #[test]
    fn decoded_bytes_count_inline_size_and_owned_contents() {
        use std::mem::size_of;
        assert_eq!("abc".to_owned().heap_bytes(), 3);
        assert_eq!(None::<String>.heap_bytes(), 0);
        assert_eq!(Some("hello".to_owned()).heap_bytes(), 5);
        assert_eq!(vec![1u8, 2, 3].heap_bytes(), 3);
        let names = vec!["ab".to_owned(), String::new(), "cde".to_owned()];
        assert_eq!(names.heap_bytes(), 3 * size_of::<String>() + 5);
        assert_eq!(
            decoded_bytes(&names),
            (size_of::<Vec<String>>() + 3 * size_of::<String>() + 5) as u64
        );
        // Capacity is not counted, so a record measures the same on both sides.
        let mut spare = String::with_capacity(100);
        spare.push('x');
        assert_eq!(spare.heap_bytes(), 1);
        assert_eq!(Backend::DebugApi.heap_bytes(), 0);
        assert_eq!(Backend::Other("pt-import".to_owned()).heap_bytes(), 9);
    }

    #[test]
    fn hex_values_round_trip_and_reject_malformed_text() {
        assert_eq!(hex::format(0), "0x0");
        assert_eq!(hex::format(0x1_4000_1000), "0x140001000");
        assert_eq!(hex::parse("0xffffffffffffffff"), Some(u64::MAX));
        assert_eq!(hex::parse("0x00000000DEADBEEF"), Some(0xDEAD_BEEF));
        for bad in [
            "",
            "0x",
            "1000",
            "0x1_0",
            "0x10000000000000000",
            "0X10",
            "0x-1",
            " 0x1",
        ] {
            assert_eq!(hex::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn sha256_digest_text_is_strict() {
        let digest = Sha256Digest::of(b"abc");
        let text = digest.to_string();
        assert_eq!(
            text,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Sha256Digest::from_hex(&text), Some(digest));
        assert_eq!(Sha256Digest::from_hex(&text.to_uppercase()), None);
        assert_eq!(Sha256Digest::from_hex(&text[1..]), None);
        assert!(serde_json::from_str::<Sha256Digest>("\"00\"").is_err());
    }

    #[test]
    fn open_enums_keep_unknown_values() {
        let known: Backend = serde_json::from_str("\"ttd-import\"").unwrap();
        assert_eq!(known, Backend::TtdImport);
        let unknown: Backend = serde_json::from_str("\"pt-import\"").unwrap();
        assert_eq!(unknown, Backend::Other("pt-import".to_owned()));
        assert_eq!(serde_json::to_string(&unknown).unwrap(), "\"pt-import\"");
        assert_eq!(
            serde_json::to_string(&Isolation::ThisMachine).unwrap(),
            "\"this-machine\""
        );
        assert_eq!(
            Backend::Other("a\u{1b}b".to_owned()).to_string(),
            "a\\u{1b}b"
        );
    }

    #[test]
    fn tags_and_flags() {
        assert!(is_trace(&MAGIC));
        assert!(!is_trace(b"ALT"));
        assert_eq!(MAGIC[4], FORMAT_GENERATION);
        assert!(Tag::END.is_known() && !Tag(*b"ZZZZ").is_known());
        assert_eq!(Tag::STEP.v1_flags(), 0);
        assert_eq!(Tag::EVNT.v1_flags(), FLAG_CRITICAL);
        assert_eq!(Tag(*b"A\nB\0").to_string(), "A\\nB\\x00");
    }
}
