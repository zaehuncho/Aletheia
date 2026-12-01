//! Bounded pcap and pcapng reader and a pcap writer (T08 §4.14, T08-P6).
//!
//! [`Reader`] reads a classic pcap file or a pcapng file from bytes in
//! memory; [`Reader::open`] collects a whole [`Pcap`]. [`Writer`] writes
//! classic pcap, and [`write_pcap`] writes a [`Pcap`] back out.
//!
//! ## Formats
//!
//! Checked on 2026-11-27 against the IETF drafts named below (from
//! `https://www.ietf.org/archive/id/`), draft-ietf-opsawg-pcaplinktype-06 for
//! link-type numbers, and the tcpdump.org `LINKTYPE_NULL`, `LINKTYPE_LOOP`,
//! `LINKTYPE_LINUX_SLL` and `LINKTYPE_LINUX_SLL2` pages:
//!
//! - pcap, draft-ietf-opsawg-pcap-04: a 24-octet file header (magic
//!   `0xA1B2C3D4` for microseconds or `0xA1B23C4D` for nanoseconds, in the
//!   writer's byte order; version 2.4; snapshot length; a LinkType field
//!   whose low 16 bits are the link type, bits 16-25 and 27 reserved, bit 26
//!   the P flag and the top four bits an FCS length in 16-bit words), then
//!   16-octet record headers each followed by the captured bytes, unpadded.
//!   Reserved LinkType bits are an error, as the draft advises. Versions 2.3
//!   and 2.4 are read; the modified-pcap magic `0xA1B2CD34` is refused.
//! - pcapng, draft-ietf-opsawg-pcapng-03: blocks of `type | total length |
//!   body | total length`, the length a multiple of 4. A Section Header Block
//!   (type `0x0A0D0D0A`, the same in either order) starts each section and its
//!   byte-order magic `0x1A2B3C4D` sets that section's order. Interface
//!   Description Blocks number interfaces from 0 within a section. Packets
//!   come from Enhanced Packet Blocks, Simple Packet Blocks (which belong to
//!   interface 0 of their section, however many it has) and the obsolete
//!   Packet Block; Decryption Secrets Blocks are kept for T08-M18. Name
//!   Resolution, Interface Statistics and Custom Blocks are skipped and
//!   counted; other block types are skipped with a diagnostic. Minor version
//!   2 reads as 0, as the draft requires. Timestamps use `if_tsresol` (powers
//!   of 10 up to 10^-19 or of 2 up to 2^-63) and `if_tsoffset`.
//!
//! ## Hostile input
//!
//! Budgets come from the caller's [`Limits`], never from the file. A file
//! over [`Limits::file_bytes`] is refused before anything is read. Every
//! length and offset is checked against the bytes present before it is used;
//! packet data are spans into the input, so a packet costs no copy, and the
//! kept lists (packets, interfaces, sections, streams, secrets, diagnostics)
//! each have a budget. Every record or block moves the reader forward by at
//! least 12 bytes, so reading ends.
//!
//! A damaged or unsupported file header (or first section header) is a
//! [`PcapError`]. Damage after it is not: the capture keeps everything read
//! before the damage and [`Completeness`] says why reading stopped. A file
//! that ends inside a record is `Truncated`; a framing fault (a record or
//! block length over its budget or not a multiple of 4, a trailing block
//! length that disagrees, a later section header that is unusable, an
//! interface block too short for its fixed fields or past the budget) is
//! `Corrupt`, because nothing after it can be located or numbered. A fault inside a well-framed pcapng block skips that block with a
//! [`Diagnostic`]. Packets past [`Limits::packets`], packets that would take
//! their stream over [`Limits::stream_bytes`], and packets of streams past
//! [`Limits::streams`] are dropped and counted in the [`Statement`].
//! Strings are labels: cut at a zero octet and at [`Limits::string_bytes`],
//! with control characters escaped.

use super::{Limits, LinkType, StreamKey, label, stream_key};
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;
use std::io::Write;

/// pcap magic: timestamps in seconds and microseconds.
pub const MAGIC_MICROS: u32 = 0xA1B2_C3D4;
/// pcap magic: timestamps in seconds and nanoseconds.
pub const MAGIC_NANOS: u32 = 0xA1B2_3C4D;
/// The modified pcap format's magic, which this reader refuses.
pub const MAGIC_MODIFIED: u32 = 0xA1B2_CD34;
pub const VERSION_MAJOR: u16 = 2;
pub const VERSION_MINOR: u16 = 4;
pub const FILE_HEADER_BYTES: usize = 24;
pub const RECORD_HEADER_BYTES: usize = 16;
/// libpcap's largest snapshot length; [`write_pcap`] writes it for an
/// interface whose snapshot length is 0 (no limit).
pub const MAX_SNAP_LEN: u32 = 262_144;

pub const BLOCK_SECTION_HEADER: u32 = 0x0A0D_0D0A;
pub const BLOCK_INTERFACE: u32 = 0x0000_0001;
/// The obsolete Packet Block (pcapng Appendix A).
pub const BLOCK_PACKET: u32 = 0x0000_0002;
pub const BLOCK_SIMPLE_PACKET: u32 = 0x0000_0003;
pub const BLOCK_NAME_RESOLUTION: u32 = 0x0000_0004;
pub const BLOCK_INTERFACE_STATISTICS: u32 = 0x0000_0005;
pub const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;
pub const BLOCK_DECRYPTION_SECRETS: u32 = 0x0000_000A;
pub const BLOCK_CUSTOM: u32 = 0x0000_0BAD;
pub const BLOCK_CUSTOM_NO_COPY: u32 = 0x4000_0BAD;
pub const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
/// Decryption Secrets Block type: a TLS key log (NSS key-log format).
pub const SECRETS_TLS_KEY_LOG: u32 = 0x544C_534B;
/// The 12 bytes of every block that are not its body.
pub const BLOCK_FRAME_BYTES: usize = 12;
/// Reader diagnostics kept per capture; later ones are counted in
/// [`Diagnostic::Suppressed`].
pub const MAX_DIAGNOSTICS: usize = 1000;

const SECTION_HEADER_MIN_BYTES: u32 = 28;
const INTERFACE_MIN_BYTES: u32 = 20;
const LINK_TYPE_BITS: u32 = 0x0000_FFFF;
/// Reserved3 (bits 16-25) and R (bit 27) of the pcap LinkType field.
const LINK_RESERVED_BITS: u32 = 0x0BFF_0000;
const LINK_FCS_PRESENT: u32 = 0x0400_0000;
const LINK_FCS_SHIFT: u32 = 28;
const MAX_FCS_WORDS: u8 = 15;
const CANCEL_STRIDE: u32 = 4096;

const OPT_END: u16 = 0;
const OPT_SHB_HARDWARE: u16 = 2;
const OPT_SHB_OS: u16 = 3;
const OPT_SHB_USER_APPLICATION: u16 = 4;
const OPT_IF_NAME: u16 = 2;
const OPT_IF_DESCRIPTION: u16 = 3;
const OPT_IF_TSRESOL: u16 = 9;
const OPT_IF_FCSLEN: u16 = 13;
const OPT_IF_TSOFFSET: u16 = 14;

/// The byte order of a pcap file or a pcapng section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        let raw: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        })
    }

    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        })
    }

    fn u64(self, bytes: &[u8], at: usize) -> Option<u64> {
        let raw: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(match self {
            Self::Little => u64::from_le_bytes(raw),
            Self::Big => u64::from_be_bytes(raw),
        })
    }
}

/// Classic pcap timestamp resolution, from the magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    Micros,
    Nanos,
}

impl Resolution {
    const fn units_per_second(self) -> u32 {
        match self {
            Self::Micros => 1_000_000,
            Self::Nanos => 1_000_000_000,
        }
    }

    const fn magic(self) -> u32 {
        match self {
            Self::Micros => MAGIC_MICROS,
            Self::Nanos => MAGIC_NANOS,
        }
    }
}

/// An interface's timestamp unit: 10^-n or 2^-n seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "base", content = "exponent", rename_all = "snake_case")]
pub enum TsResolution {
    Decimal(u8),
    Binary(u8),
}

impl TsResolution {
    /// pcapng's default when an interface has no `if_tsresol`.
    pub const MICROS: Self = Self::Decimal(6);

    /// Units per second, or `None` when that does not fit 64 bits
    /// (10^-20 and finer, 2^-64 and finer).
    pub fn units_per_second(self) -> Option<u64> {
        match self {
            Self::Decimal(exponent) => 10u64.checked_pow(u32::from(exponent)),
            Self::Binary(exponent) => 1u64.checked_shl(u32::from(exponent)),
        }
    }

    fn from_option(value: u8) -> Self {
        if value & 0x80 == 0 {
            Self::Decimal(value)
        } else {
            Self::Binary(value & 0x7F)
        }
    }
}

/// Seconds since 1970-01-01 00:00:00 UTC and nanoseconds within the second.
/// Finer pcapng units are cut to nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Timestamp {
    pub secs: i64,
    /// Always below 1,000,000,000.
    pub nanos: u32,
}

/// Frame Check Sequence octets at the end of each packet, as the file states
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "source", content = "value", rename_all = "snake_case")]
pub enum Fcs {
    /// pcap LinkType field with the P flag: a count of 16-bit words.
    Words16(u8),
    /// pcapng `if_fcslen`, as stored. The draft calls it a count of bits and
    /// gives an example that reads as octets, so the value is not converted.
    IfFcslen(u8),
}

/// What kind of file was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Format {
    Pcap {
        byte_order: ByteOrder,
        resolution: Resolution,
        major: u16,
        minor: u16,
    },
    Pcapng,
}

/// One pcapng section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Section {
    pub offset: u64,
    pub byte_order: ByteOrder,
    pub major: u16,
    /// 0, or 2, which reads as 0.
    pub minor: u16,
    /// `None` when the header gives no length (-1, or any negative value).
    pub section_length: Option<u64>,
    pub hardware: Option<String>,
    pub os: Option<String>,
    pub user_application: Option<String>,
}

/// One capture interface. A pcap file has exactly one; a pcapng file one per
/// Interface Description Block, across all sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    /// Index into [`Pcap::sections`]; 0 for a pcap file.
    pub section: u32,
    /// The interface ID within its section.
    pub id: u32,
    /// The Interface Description Block's offset; 0 for a pcap file.
    pub offset: u64,
    pub link_type: LinkType,
    /// 0 means no limit (pcapng). A pcap file's 0 is kept as found and
    /// noted with [`Diagnostic::ZeroSnapLen`].
    pub snap_len: u32,
    pub fcs: Option<Fcs>,
    pub resolution: TsResolution,
    /// `if_tsoffset`, in seconds; 0 when absent.
    pub ts_offset: i64,
    pub name: Option<String>,
    pub description: Option<String>,
}

/// One kept packet. `data` borrows the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Packet<'a> {
    /// Index into [`Pcap::interfaces`].
    pub interface: u32,
    /// Offset of the record (pcap) or block (pcapng) in the file.
    pub offset: u64,
    /// `None` for a Simple Packet Block, which has none, or when the
    /// timestamp does not fit (see [`Diagnostic::TimestampOutOfRange`]).
    pub timestamp: Option<Timestamp>,
    pub original_len: u32,
    #[serde(rename = "captured_len", serialize_with = "serialize_len")]
    pub data: &'a [u8],
    /// Index into [`Pcap::streams`], when the packet belongs to one.
    pub stream: Option<u32>,
}

/// One kept Decryption Secrets Block. `data` borrows the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Secrets<'a> {
    /// Index into [`Pcap::sections`].
    pub section: u32,
    pub offset: u64,
    /// For example [`SECRETS_TLS_KEY_LOG`].
    pub secrets_type: u32,
    #[serde(rename = "len", serialize_with = "serialize_len")]
    pub data: &'a [u8],
}

/// `len` bytes of `bytes` from `start`, when all are present.
fn span(bytes: &[u8], start: usize, len: u32) -> Option<&[u8]> {
    bytes.get(start..start.checked_add(usize::try_from(len).ok()?)?)
}

fn serialize_len<S: Serializer>(data: &&[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(data.len() as u64)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DropCount {
    pub packets: u64,
    /// Captured bytes of the dropped packets.
    pub bytes: u64,
}

impl DropCount {
    fn add(&mut self, bytes: usize) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes as u64);
    }
}

/// Packets read whole and not kept, by reason. A packet past
/// [`Limits::packets`] counts there whatever its stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Drops {
    pub packet_limit: DropCount,
    pub stream_bytes: DropCount,
    pub stream_table: DropCount,
}

/// One TCP or UDP stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Stream {
    pub key: StreamKey,
    /// Kept packets and their captured bytes.
    pub packets: u64,
    pub bytes: u64,
    /// Packets that would have taken `bytes` over [`Limits::stream_bytes`].
    pub dropped: DropCount,
}

/// What the reader saw, kept and dropped; T08-M18 carries it into the run's
/// coverage statement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Statement {
    /// Packet records and packet blocks read whole and well formed, kept or
    /// dropped. Malformed packet blocks are in the diagnostics instead.
    pub packet_records: u64,
    pub packets: u64,
    pub captured_bytes: u64,
    /// pcapng blocks read and not used: Name Resolution, Interface
    /// Statistics, Custom, unknown and malformed blocks, and secrets over
    /// budget.
    pub skipped_blocks: u64,
    pub dropped: Drops,
}

/// Which structural budget a [`RecordError::LimitExceeded`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    Sections,
    Interfaces,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sections => "sections",
            Self::Interfaces => "interfaces",
        })
    }
}

/// Why reading stopped before the end of the file. Everything before
/// `offset` was read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordError {
    #[error("record at offset {offset}: captured length {len} is over the {limit}-byte limit")]
    OversizePacket { offset: u64, len: u32, limit: u32 },
    #[error(
        "block {block_type:#010x} at offset {offset}: total length {len} is under 12 or not a \
         multiple of 4"
    )]
    BadBlockLength {
        offset: u64,
        block_type: u32,
        len: u32,
    },
    #[error(
        "block {block_type:#010x} at offset {offset}: total length {len} is over the \
         {limit}-byte limit"
    )]
    OversizeBlock {
        offset: u64,
        block_type: u32,
        len: u32,
        limit: u32,
    },
    #[error(
        "block {block_type:#010x} at offset {offset}: total length {leading} at the start and \
         {trailing} at the end"
    )]
    LengthMismatch {
        offset: u64,
        block_type: u32,
        leading: u32,
        trailing: u32,
    },
    #[error(
        "block {block_type:#010x} at offset {offset} is {len} bytes, under its {min}-byte minimum"
    )]
    BlockTooShort {
        offset: u64,
        block_type: u32,
        len: u32,
        min: u32,
    },
    #[error("section header at offset {offset}: byte-order magic {magic:#010x} is not 0x1a2b3c4d")]
    BadByteOrderMagic { offset: u64, magic: u32 },
    #[error("section header at offset {offset}: pcapng version {major}.{minor} is not read")]
    UnsupportedSectionVersion { offset: u64, major: u16, minor: u16 },
    #[error("block at offset {offset}: more than {limit} {budget}")]
    LimitExceeded {
        offset: u64,
        budget: LimitKind,
        limit: usize,
    },
}

/// How much of the file was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    /// The file ends inside the record or block at `offset`.
    Truncated {
        offset: u64,
    },
    Corrupt {
        error: RecordError,
    },
}

/// Why a well-framed pcapng block was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlockProblem {
    /// The body is shorter than the block's fixed fields.
    TooShort {
        len: u32,
        min: u32,
    },
    /// The captured length runs past the block body.
    PacketBeyondBlock {
        captured: u32,
    },
    OversizePacket {
        captured: u32,
        limit: u32,
    },
    /// The secrets length runs past the block body.
    SecretsBeyondBlock {
        len: u32,
    },
}

impl fmt::Display for BlockProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len, min } => {
                write!(f, "it is {len} bytes, under its {min}-byte minimum")
            }
            Self::PacketBeyondBlock { captured } => {
                write!(f, "its {captured} captured bytes run past the block")
            }
            Self::OversizePacket { captured, limit } => write!(
                f,
                "its {captured} captured bytes are over the {limit}-byte limit"
            ),
            Self::SecretsBeyondBlock { len } => {
                write!(f, "its {len} secrets bytes run past the block")
            }
        }
    }
}

/// Why the rest of an options list was ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OptionProblem {
    /// Fewer than 4 bytes remain for the option header.
    TruncatedHeader,
    /// The option value runs past the block.
    BeyondBlock { len: u16 },
    /// A fixed-length option with another length; that option is ignored and
    /// the list goes on.
    BadLength { len: u16, expected: u16 },
}

/// Something the reader noticed or skipped without stopping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    /// A pcap header's snapshot length is 0, which the format forbids.
    ZeroSnapLen,
    /// A pcap LinkType field has FCS-length bits without the P flag; the FCS
    /// length is unknown.
    FcsLengthWithoutFlag {
        field: u32,
    },
    /// Packets on this interface are kept, but no stream is found for them.
    UndecodedLinkType {
        interface: u32,
        link_type: LinkType,
    },
    CapturedOverSnapLen {
        offset: u64,
        captured: u32,
        snap_len: u32,
    },
    /// Allowed only when copied from another file; kept as found.
    OriginalShorterThanCaptured {
        offset: u64,
        captured: u32,
        original: u32,
    },
    /// A pcap timestamp fraction of a second or more; carried into seconds.
    TimestampFractionOverflow {
        offset: u64,
        fraction: u32,
    },
    /// A pcapng timestamp plus `if_tsoffset` does not fit; the packet has
    /// no timestamp.
    TimestampOutOfRange {
        offset: u64,
    },
    /// An `if_tsresol` too fine for 64-bit units; microseconds are used.
    BadTimestampResolution {
        offset: u64,
        value: u8,
    },
    MalformedOption {
        offset: u64,
        block_type: u32,
        code: Option<u16>,
        problem: OptionProblem,
    },
    MalformedBlock {
        offset: u64,
        block_type: u32,
        problem: BlockProblem,
    },
    /// A packet block names an interface its section lacks; skipped.
    UnknownInterface {
        offset: u64,
        block_type: u32,
        interface: u32,
    },
    UnknownBlock {
        offset: u64,
        block_type: u32,
        len: u32,
    },
    /// A Decryption Secrets Block over the secrets budget; skipped.
    SecretsDropped {
        offset: u64,
        len: u32,
    },
    Suppressed {
        count: u64,
    },
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSnapLen => f.write_str("the pcap header's snapshot length is 0"),
            Self::FcsLengthWithoutFlag { field } => write!(
                f,
                "LinkType field {field:#010x} has FCS-length bits without the P flag; the FCS \
                 length is unknown"
            ),
            Self::UndecodedLinkType {
                interface,
                link_type,
            } => write!(
                f,
                "interface {interface} has {link_type}, which is not decoded: its packets have \
                 no stream"
            ),
            Self::CapturedOverSnapLen {
                offset,
                captured,
                snap_len,
            } => write!(
                f,
                "packet at offset {offset}: {captured} captured bytes over the snapshot length \
                 {snap_len}"
            ),
            Self::OriginalShorterThanCaptured {
                offset,
                captured,
                original,
            } => write!(
                f,
                "packet at offset {offset}: original length {original} under captured length \
                 {captured}"
            ),
            Self::TimestampFractionOverflow { offset, fraction } => write!(
                f,
                "packet at offset {offset}: timestamp fraction {fraction} is a second or more"
            ),
            Self::TimestampOutOfRange { offset } => write!(
                f,
                "packet at offset {offset}: the timestamp does not fit 64-bit seconds"
            ),
            Self::BadTimestampResolution { offset, value } => write!(
                f,
                "interface at offset {offset}: if_tsresol {value:#04x} is too fine; \
                 microseconds are used"
            ),
            Self::MalformedOption {
                offset,
                block_type,
                code,
                problem,
            } => {
                write!(f, "block {block_type:#010x} at offset {offset}: option ")?;
                if let Some(code) = code {
                    write!(f, "{code} ")?;
                }
                match problem {
                    OptionProblem::TruncatedHeader => {
                        f.write_str("header is cut short; later options are ignored")
                    }
                    OptionProblem::BeyondBlock { len } => write!(
                        f,
                        "value of {len} bytes runs past the block; later options are ignored"
                    ),
                    OptionProblem::BadLength { len, expected } => write!(
                        f,
                        "is {len} bytes where {expected} are required; it is ignored"
                    ),
                }
            }
            Self::MalformedBlock {
                offset,
                block_type,
                problem,
            } => write!(
                f,
                "block {block_type:#010x} at offset {offset} is skipped: {problem}"
            ),
            Self::UnknownInterface {
                offset,
                block_type,
                interface,
            } => write!(
                f,
                "block {block_type:#010x} at offset {offset} names interface {interface}, which \
                 its section lacks; skipped"
            ),
            Self::UnknownBlock {
                offset,
                block_type,
                len,
            } => write!(
                f,
                "unknown block {block_type:#010x} of {len} bytes at offset {offset} is skipped"
            ),
            Self::SecretsDropped { offset, len } => write!(
                f,
                "decryption secrets of {len} bytes at offset {offset} are over budget and not kept"
            ),
            Self::Suppressed { count } => write!(f, "{count} further diagnostics were suppressed"),
        }
    }
}

/// Failures that leave no usable capture.
#[derive(Debug, thiserror::Error)]
pub enum PcapError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("capture is {len} bytes, over the {limit}-byte limit")]
    FileTooLarge { len: u64, limit: u64 },
    #[error("not a pcap or pcapng file")]
    NotCapture,
    #[error("pcap magic {magic:#010x} (modified pcap) is not read")]
    UnsupportedMagic { magic: u32 },
    #[error("the file header is truncated")]
    HeaderTruncated,
    #[error("capture format version {major}.{minor} is not read")]
    UnsupportedVersion { major: u16, minor: u16 },
    #[error(
        "pcap LinkType field {field:#010x} has reserved bits set (bits 16-25 or 27 must be zero)"
    )]
    BadLinkTypeField { field: u32 },
    #[error("the first section header is unusable: {0}")]
    BadSectionHeader(RecordError),
}

/// A capture read by [`Reader::open`], possibly partial; see
/// [`Pcap::completeness`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pcap<'a> {
    pub format: Format,
    /// pcapng sections in file order; empty for a pcap file.
    pub sections: Vec<Section>,
    pub interfaces: Vec<Interface>,
    pub packets: Vec<Packet<'a>>,
    /// In order of each stream's first kept packet.
    pub streams: Vec<Stream>,
    pub secrets: Vec<Secrets<'a>>,
    pub statement: Statement,
    pub completeness: Completeness,
    pub diagnostics: Vec<Diagnostic>,
}

impl Pcap<'_> {
    pub fn is_complete(&self) -> bool {
        self.completeness == Completeness::Complete
    }
}

enum Kind {
    Pcap {
        order: ByteOrder,
        resolution: Resolution,
    },
    Pcapng {
        order: ByteOrder,
        /// Global interface indices of the current section, by interface ID.
        section_interfaces: Vec<u32>,
    },
}

/// A packet read from the file, before the packet and stream budgets.
struct Candidate<'a> {
    interface: u32,
    offset: u64,
    timestamp: Option<Timestamp>,
    original_len: u32,
    data: &'a [u8],
}

enum Step<'a> {
    Candidate(Candidate<'a>),
    Continue,
    Done(Completeness),
}

enum Fault {
    Truncated,
    Corrupt(RecordError),
}

impl Fault {
    fn completeness(self, offset: usize) -> Completeness {
        match self {
            Self::Truncated => Completeness::Truncated {
                offset: offset as u64,
            },
            Self::Corrupt(error) => Completeness::Corrupt { error },
        }
    }
}

/// Streams packets out of a pcap or pcapng file after validating its header.
pub struct Reader<'a> {
    bytes: &'a [u8],
    limits: Limits,
    pos: usize,
    format: Format,
    kind: Kind,
    sections: Vec<Section>,
    interfaces: Vec<Interface>,
    secrets: Vec<Secrets<'a>>,
    secrets_bytes: u64,
    streams: Vec<Stream>,
    stream_index: HashMap<StreamKey, u32>,
    statement: Statement,
    diagnostics: Vec<Diagnostic>,
    suppressed: u64,
    completeness: Option<Completeness>,
    steps: u32,
}

impl<'a> Reader<'a> {
    /// Validates the file header (pcap) or the first section header
    /// (pcapng).
    pub fn new(bytes: &'a [u8], limits: Limits) -> Result<Self, PcapError> {
        if bytes.len() as u64 > limits.file_bytes {
            return Err(PcapError::FileTooLarge {
                len: bytes.len() as u64,
                limit: limits.file_bytes,
            });
        }
        let first: [u8; 4] = bytes
            .get(..4)
            .and_then(|head| head.try_into().ok())
            .ok_or(PcapError::NotCapture)?;
        let (le, be) = (u32::from_le_bytes(first), u32::from_be_bytes(first));
        let mut reader = Self {
            bytes,
            limits,
            pos: 0,
            format: Format::Pcapng,
            kind: Kind::Pcapng {
                order: ByteOrder::Little,
                section_interfaces: Vec::new(),
            },
            sections: Vec::new(),
            interfaces: Vec::new(),
            secrets: Vec::new(),
            secrets_bytes: 0,
            streams: Vec::new(),
            stream_index: HashMap::new(),
            statement: Statement::default(),
            diagnostics: Vec::new(),
            suppressed: 0,
            completeness: None,
            steps: 0,
        };
        if le == BLOCK_SECTION_HEADER {
            return match reader.section_header(0) {
                Ok(()) => Ok(reader),
                Err(Fault::Truncated) => Err(PcapError::HeaderTruncated),
                Err(Fault::Corrupt(RecordError::UnsupportedSectionVersion {
                    major,
                    minor,
                    ..
                })) => Err(PcapError::UnsupportedVersion { major, minor }),
                Err(Fault::Corrupt(error)) => Err(PcapError::BadSectionHeader(error)),
            };
        }
        let (order, resolution) = match (le, be) {
            (MAGIC_MICROS, _) => (ByteOrder::Little, Resolution::Micros),
            (MAGIC_NANOS, _) => (ByteOrder::Little, Resolution::Nanos),
            (_, MAGIC_MICROS) => (ByteOrder::Big, Resolution::Micros),
            (_, MAGIC_NANOS) => (ByteOrder::Big, Resolution::Nanos),
            (MAGIC_MODIFIED, _) | (_, MAGIC_MODIFIED) => {
                return Err(PcapError::UnsupportedMagic {
                    magic: MAGIC_MODIFIED,
                });
            }
            _ => return Err(PcapError::NotCapture),
        };
        let header = bytes
            .get(..FILE_HEADER_BYTES)
            .ok_or(PcapError::HeaderTruncated)?;
        let field = |at: usize| order.u32(header, at).unwrap_or(0);
        let major = order.u16(header, 4).unwrap_or(0);
        let minor = order.u16(header, 6).unwrap_or(0);
        if major != VERSION_MAJOR || !(minor == 3 || minor == VERSION_MINOR) {
            return Err(PcapError::UnsupportedVersion { major, minor });
        }
        let snap_len = field(16);
        let link_field = field(20);
        if link_field & LINK_RESERVED_BITS != 0 {
            return Err(PcapError::BadLinkTypeField { field: link_field });
        }
        let fcs_words = (link_field >> LINK_FCS_SHIFT) as u8;
        let fcs = if link_field & LINK_FCS_PRESENT != 0 {
            Some(Fcs::Words16(fcs_words))
        } else {
            if fcs_words != 0 {
                reader.note(Diagnostic::FcsLengthWithoutFlag { field: link_field });
            }
            None
        };
        if snap_len == 0 {
            reader.note(Diagnostic::ZeroSnapLen);
        }
        reader.format = Format::Pcap {
            byte_order: order,
            resolution,
            major,
            minor,
        };
        reader.kind = Kind::Pcap { order, resolution };
        reader.add_interface(Interface {
            section: 0,
            id: 0,
            offset: 0,
            link_type: LinkType((link_field & LINK_TYPE_BITS) as u16),
            snap_len,
            fcs,
            resolution: match resolution {
                Resolution::Micros => TsResolution::Decimal(6),
                Resolution::Nanos => TsResolution::Decimal(9),
            },
            ts_offset: 0,
            name: None,
            description: None,
        });
        reader.pos = FILE_HEADER_BYTES;
        Ok(reader)
    }

    /// Reads a whole capture.
    pub fn open(
        bytes: &'a [u8],
        limits: Limits,
        cancel: Cancellation<'_>,
    ) -> Result<Pcap<'a>, PcapError> {
        cancel.check()?;
        let mut reader = Self::new(bytes, limits)?;
        let mut packets = Vec::new();
        while let Some(packet) = reader.next_packet(cancel)? {
            packets.push(packet);
        }
        let mut pcap = reader.finish();
        pcap.packets = packets;
        Ok(pcap)
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Interfaces seen so far.
    pub fn interfaces(&self) -> &[Interface] {
        &self.interfaces
    }

    /// The next kept packet, or `None` once reading has stopped; dropped
    /// packets and non-packet blocks are handled on the way.
    pub fn next_packet(
        &mut self,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Packet<'a>>, Cancelled> {
        while self.completeness.is_none() {
            self.steps = self.steps.wrapping_add(1);
            if self.steps.is_multiple_of(CANCEL_STRIDE) {
                cancel.check()?;
            }
            let step = match self.kind {
                Kind::Pcap { order, resolution } => self.pcap_step(order, resolution),
                Kind::Pcapng { .. } => self.pcapng_step(),
            };
            match step {
                Step::Candidate(candidate) => {
                    if let Some(packet) = self.accept(candidate) {
                        return Ok(Some(packet));
                    }
                }
                Step::Continue => {}
                Step::Done(completeness) => self.completeness = Some(completeness),
            }
        }
        Ok(None)
    }

    /// Everything but the packets, which a streaming caller kept itself.
    /// Reading that had not stopped is reported as truncated at the current
    /// position.
    pub fn finish(mut self) -> Pcap<'a> {
        if self.suppressed > 0 {
            self.diagnostics.push(Diagnostic::Suppressed {
                count: self.suppressed,
            });
        }
        let completeness = self.completeness.take().unwrap_or(Completeness::Truncated {
            offset: self.pos as u64,
        });
        Pcap {
            format: self.format,
            sections: self.sections,
            interfaces: self.interfaces,
            packets: Vec::new(),
            streams: self.streams,
            secrets: self.secrets,
            statement: self.statement,
            completeness,
            diagnostics: self.diagnostics,
        }
    }

    fn note(&mut self, diagnostic: Diagnostic) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(diagnostic);
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
        }
    }

    /// Callers check [`Limits::interfaces`] first.
    fn add_interface(&mut self, interface: Interface) -> u32 {
        let index = self.interfaces.len() as u32;
        if !interface.link_type.is_decodable() {
            self.note(Diagnostic::UndecodedLinkType {
                interface: index,
                link_type: interface.link_type,
            });
        }
        self.interfaces.push(interface);
        index
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or_default()
    }

    fn pcap_step(&mut self, order: ByteOrder, resolution: Resolution) -> Step<'a> {
        let at = self.pos;
        let rest = self.rest();
        if rest.is_empty() {
            return Step::Done(Completeness::Complete);
        }
        let Some(header) = rest.get(..RECORD_HEADER_BYTES) else {
            return Step::Done(Fault::Truncated.completeness(at));
        };
        let field = |offset: usize| order.u32(header, offset).unwrap_or(0);
        let (secs, fraction, captured, original) = (field(0), field(4), field(8), field(12));
        if captured > self.limits.packet_bytes {
            return Step::Done(Completeness::Corrupt {
                error: RecordError::OversizePacket {
                    offset: at as u64,
                    len: captured,
                    limit: self.limits.packet_bytes,
                },
            });
        }
        let Some(data) = span(rest, RECORD_HEADER_BYTES, captured) else {
            return Step::Done(Fault::Truncated.completeness(at));
        };
        self.pos = at + RECORD_HEADER_BYTES + data.len();
        let units = resolution.units_per_second();
        let mut timestamp = Timestamp {
            secs: i64::from(secs),
            nanos: 0,
        };
        let mut fraction_left = fraction;
        if fraction >= units {
            self.note(Diagnostic::TimestampFractionOverflow {
                offset: at as u64,
                fraction,
            });
            timestamp.secs += i64::from(fraction / units);
            fraction_left = fraction % units;
        }
        timestamp.nanos = match resolution {
            Resolution::Micros => fraction_left * 1000,
            Resolution::Nanos => fraction_left,
        };
        Step::Candidate(Candidate {
            interface: 0,
            offset: at as u64,
            timestamp: Some(timestamp),
            original_len: original,
            data,
        })
    }

    fn pcapng_order(&self) -> ByteOrder {
        match &self.kind {
            Kind::Pcapng { order, .. } => *order,
            Kind::Pcap { order, .. } => *order,
        }
    }

    fn section_interface(&self, id: u32) -> Option<u32> {
        match &self.kind {
            Kind::Pcapng {
                section_interfaces, ..
            } => section_interfaces.get(id as usize).copied(),
            Kind::Pcap { .. } => None,
        }
    }

    fn section_interface_count(&self) -> u32 {
        match &self.kind {
            Kind::Pcapng {
                section_interfaces, ..
            } => section_interfaces.len() as u32,
            Kind::Pcap { .. } => 0,
        }
    }

    /// Checks one block's framing at `at` and returns its type and body.
    fn frame(&self, at: usize, order: ByteOrder) -> Result<(u32, &'a [u8]), Fault> {
        let rest = self.bytes.get(at..).unwrap_or_default();
        let (Some(block_type), Some(total)) = (order.u32(rest, 0), order.u32(rest, 4)) else {
            return Err(Fault::Truncated);
        };
        let offset = at as u64;
        if (total as usize) < BLOCK_FRAME_BYTES || !total.is_multiple_of(4) {
            return Err(Fault::Corrupt(RecordError::BadBlockLength {
                offset,
                block_type,
                len: total,
            }));
        }
        if total > self.limits.block_bytes {
            return Err(Fault::Corrupt(RecordError::OversizeBlock {
                offset,
                block_type,
                len: total,
                limit: self.limits.block_bytes,
            }));
        }
        let total = total as usize;
        let Some(block) = rest.get(..total) else {
            return Err(Fault::Truncated);
        };
        let trailing = order.u32(block, total - 4).unwrap_or(0);
        if trailing as usize != total {
            return Err(Fault::Corrupt(RecordError::LengthMismatch {
                offset,
                block_type,
                leading: total as u32,
                trailing,
            }));
        }
        Ok((block_type, &block[8..total - 4]))
    }

    /// Reads the Section Header Block at `at`, starts its section and moves
    /// past it.
    fn section_header(&mut self, at: usize) -> Result<(), Fault> {
        let rest = self.bytes.get(at..).unwrap_or_default();
        let magic: [u8; 4] = rest
            .get(8..12)
            .and_then(|magic| magic.try_into().ok())
            .ok_or(Fault::Truncated)?;
        let order = if u32::from_le_bytes(magic) == BYTE_ORDER_MAGIC {
            ByteOrder::Little
        } else if u32::from_be_bytes(magic) == BYTE_ORDER_MAGIC {
            ByteOrder::Big
        } else {
            return Err(Fault::Corrupt(RecordError::BadByteOrderMagic {
                offset: at as u64,
                magic: u32::from_le_bytes(magic),
            }));
        };
        let (_, body) = self.frame(at, order)?;
        let total = body.len() + BLOCK_FRAME_BYTES;
        if (total as u32) < SECTION_HEADER_MIN_BYTES {
            return Err(Fault::Corrupt(RecordError::BlockTooShort {
                offset: at as u64,
                block_type: BLOCK_SECTION_HEADER,
                len: total as u32,
                min: SECTION_HEADER_MIN_BYTES,
            }));
        }
        let major = order.u16(body, 4).unwrap_or(0);
        let minor = order.u16(body, 6).unwrap_or(0);
        if major != 1 || !(minor == 0 || minor == 2) {
            return Err(Fault::Corrupt(RecordError::UnsupportedSectionVersion {
                offset: at as u64,
                major,
                minor,
            }));
        }
        if self.sections.len() >= self.limits.sections {
            return Err(Fault::Corrupt(RecordError::LimitExceeded {
                offset: at as u64,
                budget: LimitKind::Sections,
                limit: self.limits.sections,
            }));
        }
        let section_length = order
            .u64(body, 8)
            .and_then(|length| u64::try_from(length as i64).ok());
        let mut section = Section {
            offset: at as u64,
            byte_order: order,
            major,
            minor,
            section_length,
            hardware: None,
            os: None,
            user_application: None,
        };
        let string_bytes = self.limits.string_bytes;
        self.options(
            at,
            BLOCK_SECTION_HEADER,
            order,
            body.get(16..).unwrap_or_default(),
            |code, value| {
                let slot = match code {
                    OPT_SHB_HARDWARE => &mut section.hardware,
                    OPT_SHB_OS => &mut section.os,
                    OPT_SHB_USER_APPLICATION => &mut section.user_application,
                    _ => return None,
                };
                if slot.is_none() {
                    *slot = Some(label(value, string_bytes));
                }
                None
            },
        );
        self.sections.push(section);
        self.kind = Kind::Pcapng {
            order,
            section_interfaces: Vec::new(),
        };
        self.pos = at + total;
        Ok(())
    }

    /// Walks an options list. `visit` sees each option and may return a
    /// [`OptionProblem::BadLength`] to report; malformed framing stops the
    /// walk with a diagnostic.
    fn options(
        &mut self,
        offset: usize,
        block_type: u32,
        order: ByteOrder,
        list: &[u8],
        mut visit: impl FnMut(u16, &[u8]) -> Option<OptionProblem>,
    ) {
        let mut at = 0usize;
        while at < list.len() {
            let (Some(code), Some(len)) = (order.u16(list, at), order.u16(list, at + 2)) else {
                self.note(Diagnostic::MalformedOption {
                    offset: offset as u64,
                    block_type,
                    code: None,
                    problem: OptionProblem::TruncatedHeader,
                });
                return;
            };
            if code == OPT_END {
                return;
            }
            let start = at + 4;
            let Some(value) = list.get(start..start + usize::from(len)) else {
                self.note(Diagnostic::MalformedOption {
                    offset: offset as u64,
                    block_type,
                    code: Some(code),
                    problem: OptionProblem::BeyondBlock { len },
                });
                return;
            };
            if let Some(problem) = visit(code, value) {
                self.note(Diagnostic::MalformedOption {
                    offset: offset as u64,
                    block_type,
                    code: Some(code),
                    problem,
                });
            }
            at = start + usize::from(len).next_multiple_of(4);
        }
    }

    fn pcapng_step(&mut self) -> Step<'a> {
        let at = self.pos;
        let rest = self.rest();
        if rest.is_empty() {
            return Step::Done(Completeness::Complete);
        }
        if rest.get(..4) == Some(&BLOCK_SECTION_HEADER.to_le_bytes()[..]) {
            return match self.section_header(at) {
                Ok(()) => Step::Continue,
                Err(fault) => Step::Done(fault.completeness(at)),
            };
        }
        let order = self.pcapng_order();
        let (block_type, body) = match self.frame(at, order) {
            Ok(framed) => framed,
            Err(fault) => return Step::Done(fault.completeness(at)),
        };
        self.pos = at + body.len() + BLOCK_FRAME_BYTES;
        match block_type {
            BLOCK_INTERFACE => self.interface_block(at, order, body),
            BLOCK_ENHANCED_PACKET | BLOCK_PACKET => self.packet_block(at, block_type, order, body),
            BLOCK_SIMPLE_PACKET => self.simple_packet_block(at, order, body),
            BLOCK_DECRYPTION_SECRETS => self.secrets_block(at, order, body),
            BLOCK_NAME_RESOLUTION
            | BLOCK_INTERFACE_STATISTICS
            | BLOCK_CUSTOM
            | BLOCK_CUSTOM_NO_COPY => {
                self.statement.skipped_blocks += 1;
                Step::Continue
            }
            _ => {
                self.statement.skipped_blocks += 1;
                self.note(Diagnostic::UnknownBlock {
                    offset: at as u64,
                    block_type,
                    len: (body.len() + BLOCK_FRAME_BYTES) as u32,
                });
                Step::Continue
            }
        }
    }

    fn skip(&mut self, at: usize, block_type: u32, problem: BlockProblem) -> Step<'a> {
        self.statement.skipped_blocks += 1;
        self.note(Diagnostic::MalformedBlock {
            offset: at as u64,
            block_type,
            problem,
        });
        Step::Continue
    }

    fn interface_block(&mut self, at: usize, order: ByteOrder, body: &[u8]) -> Step<'a> {
        let total = (body.len() + BLOCK_FRAME_BYTES) as u32;
        // Interface IDs count blocks, so a block that cannot be an interface
        // makes every later ID in the section unreliable: stop.
        if total < INTERFACE_MIN_BYTES {
            return Step::Done(Completeness::Corrupt {
                error: RecordError::BlockTooShort {
                    offset: at as u64,
                    block_type: BLOCK_INTERFACE,
                    len: total,
                    min: INTERFACE_MIN_BYTES,
                },
            });
        }
        if self.interfaces.len() >= self.limits.interfaces {
            return Step::Done(Completeness::Corrupt {
                error: RecordError::LimitExceeded {
                    offset: at as u64,
                    budget: LimitKind::Interfaces,
                    limit: self.limits.interfaces,
                },
            });
        }
        let id = self.section_interface_count();
        let mut interface = Interface {
            section: self.sections.len().saturating_sub(1) as u32,
            id,
            offset: at as u64,
            link_type: LinkType(order.u16(body, 0).unwrap_or(0)),
            snap_len: order.u32(body, 4).unwrap_or(0),
            fcs: None,
            resolution: TsResolution::MICROS,
            ts_offset: 0,
            name: None,
            description: None,
        };
        let string_bytes = self.limits.string_bytes;
        let mut bad_resolution = None;
        self.options(
            at,
            BLOCK_INTERFACE,
            order,
            body.get(8..).unwrap_or_default(),
            |code, value| {
                let fixed = |expected: u16| {
                    (value.len() != usize::from(expected)).then_some(OptionProblem::BadLength {
                        len: value.len() as u16,
                        expected,
                    })
                };
                match code {
                    OPT_IF_NAME if interface.name.is_none() => {
                        interface.name = Some(label(value, string_bytes));
                    }
                    OPT_IF_DESCRIPTION if interface.description.is_none() => {
                        interface.description = Some(label(value, string_bytes));
                    }
                    OPT_IF_TSRESOL => {
                        if let Some(problem) = fixed(1) {
                            return Some(problem);
                        }
                        let resolution = TsResolution::from_option(value[0]);
                        if resolution.units_per_second().is_some() {
                            interface.resolution = resolution;
                        } else {
                            bad_resolution = Some(value[0]);
                        }
                    }
                    OPT_IF_FCSLEN => {
                        if let Some(problem) = fixed(1) {
                            return Some(problem);
                        }
                        interface.fcs = Some(Fcs::IfFcslen(value[0]));
                    }
                    OPT_IF_TSOFFSET => {
                        if let Some(problem) = fixed(8) {
                            return Some(problem);
                        }
                        interface.ts_offset = order.u64(value, 0).unwrap_or(0) as i64;
                    }
                    _ => {}
                }
                None
            },
        );
        if let Some(value) = bad_resolution {
            self.note(Diagnostic::BadTimestampResolution {
                offset: at as u64,
                value,
            });
        }
        let index = self.add_interface(interface);
        if let Kind::Pcapng {
            section_interfaces, ..
        } = &mut self.kind
        {
            section_interfaces.push(index);
        }
        Step::Continue
    }

    /// The Enhanced Packet Block and the obsolete Packet Block share a layout
    /// after their first word.
    fn packet_block(
        &mut self,
        at: usize,
        block_type: u32,
        order: ByteOrder,
        body: &'a [u8],
    ) -> Step<'a> {
        const FIXED: usize = 20;
        if body.len() < FIXED {
            return self.skip(
                at,
                block_type,
                BlockProblem::TooShort {
                    len: (body.len() + BLOCK_FRAME_BYTES) as u32,
                    min: (FIXED + BLOCK_FRAME_BYTES) as u32,
                },
            );
        }
        let word = |offset: usize| order.u32(body, offset).unwrap_or(0);
        let interface = if block_type == BLOCK_PACKET {
            u32::from(order.u16(body, 0).unwrap_or(0))
        } else {
            word(0)
        };
        let units = (u64::from(word(4)) << 32) | u64::from(word(8));
        let (captured, original) = (word(12), word(16));
        let Some(global) = self.section_interface(interface) else {
            self.statement.skipped_blocks += 1;
            self.note(Diagnostic::UnknownInterface {
                offset: at as u64,
                block_type,
                interface,
            });
            return Step::Continue;
        };
        if captured > self.limits.packet_bytes {
            let limit = self.limits.packet_bytes;
            return self.skip(
                at,
                block_type,
                BlockProblem::OversizePacket { captured, limit },
            );
        }
        let Some(data) = span(body, FIXED, captured) else {
            return self.skip(at, block_type, BlockProblem::PacketBeyondBlock { captured });
        };
        let timestamp = self.units_timestamp(at, global, units);
        Step::Candidate(Candidate {
            interface: global,
            offset: at as u64,
            timestamp,
            original_len: original,
            data,
        })
    }

    fn simple_packet_block(&mut self, at: usize, order: ByteOrder, body: &'a [u8]) -> Step<'a> {
        let block_type = BLOCK_SIMPLE_PACKET;
        let Some(original) = order.u32(body, 0) else {
            return self.skip(
                at,
                block_type,
                BlockProblem::TooShort {
                    len: (body.len() + BLOCK_FRAME_BYTES) as u32,
                    min: 16,
                },
            );
        };
        // draft-ietf-opsawg-pcapng-03 section 4: a Simple Packet Block
        // implicitly refers to interface 0 (section 4.4: the interface of the
        // section's first Interface Description Block), however many
        // interfaces the section has.
        let Some(global) = self.section_interface(0) else {
            self.statement.skipped_blocks += 1;
            self.note(Diagnostic::UnknownInterface {
                offset: at as u64,
                block_type,
                interface: 0,
            });
            return Step::Continue;
        };
        let snap_len = self.interfaces[global as usize].snap_len;
        let captured = if snap_len == 0 {
            original
        } else {
            original.min(snap_len)
        };
        if captured > self.limits.packet_bytes {
            let limit = self.limits.packet_bytes;
            return self.skip(
                at,
                block_type,
                BlockProblem::OversizePacket { captured, limit },
            );
        }
        let Some(data) = span(body, 4, captured) else {
            return self.skip(at, block_type, BlockProblem::PacketBeyondBlock { captured });
        };
        Step::Candidate(Candidate {
            interface: global,
            offset: at as u64,
            timestamp: None,
            original_len: original,
            data,
        })
    }

    fn secrets_block(&mut self, at: usize, order: ByteOrder, body: &'a [u8]) -> Step<'a> {
        let block_type = BLOCK_DECRYPTION_SECRETS;
        let (Some(secrets_type), Some(len)) = (order.u32(body, 0), order.u32(body, 4)) else {
            return self.skip(
                at,
                block_type,
                BlockProblem::TooShort {
                    len: (body.len() + BLOCK_FRAME_BYTES) as u32,
                    min: 20,
                },
            );
        };
        let Some(data) = span(body, 8, len) else {
            return self.skip(at, block_type, BlockProblem::SecretsBeyondBlock { len });
        };
        if self.secrets.len() >= self.limits.secrets
            || self.secrets_bytes + u64::from(len) > self.limits.secrets_bytes
        {
            self.statement.skipped_blocks += 1;
            self.note(Diagnostic::SecretsDropped {
                offset: at as u64,
                len,
            });
            return Step::Continue;
        }
        self.secrets_bytes += u64::from(len);
        self.secrets.push(Secrets {
            section: self.sections.len().saturating_sub(1) as u32,
            offset: at as u64,
            secrets_type,
            data,
        });
        Step::Continue
    }

    /// A pcapng timestamp in the interface's units, plus its offset.
    fn units_timestamp(&mut self, at: usize, interface: u32, units: u64) -> Option<Timestamp> {
        let interface = &self.interfaces[interface as usize];
        let per_second = interface.resolution.units_per_second().unwrap_or(1_000_000);
        let fraction = u128::from(units % per_second) * 1_000_000_000 / u128::from(per_second);
        let secs = i128::from(units / per_second) + i128::from(interface.ts_offset);
        match i64::try_from(secs) {
            Ok(secs) => Some(Timestamp {
                secs,
                nanos: fraction as u32,
            }),
            Err(_) => {
                self.note(Diagnostic::TimestampOutOfRange { offset: at as u64 });
                None
            }
        }
    }

    /// Applies the packet and stream budgets.
    fn accept(&mut self, candidate: Candidate<'a>) -> Option<Packet<'a>> {
        let Candidate {
            interface,
            offset,
            timestamp,
            original_len,
            data,
        } = candidate;
        let captured = data.len() as u32;
        self.statement.packet_records += 1;
        let (link_type, snap_len) = {
            let interface = &self.interfaces[interface as usize];
            (interface.link_type, interface.snap_len)
        };
        if snap_len != 0 && captured > snap_len {
            self.note(Diagnostic::CapturedOverSnapLen {
                offset,
                captured,
                snap_len,
            });
        }
        if original_len < captured {
            self.note(Diagnostic::OriginalShorterThanCaptured {
                offset,
                captured,
                original: original_len,
            });
        }
        if self.statement.packets >= self.limits.packets {
            self.statement.dropped.packet_limit.add(data.len());
            return None;
        }
        let stream = match stream_key(link_type, data) {
            None => None,
            Some(key) => {
                let index = match self.stream_index.get(&key) {
                    Some(&index) => index,
                    None => {
                        if self.streams.len() >= self.limits.streams {
                            self.statement.dropped.stream_table.add(data.len());
                            return None;
                        }
                        let index = self.streams.len() as u32;
                        self.streams.push(Stream {
                            key,
                            packets: 0,
                            bytes: 0,
                            dropped: DropCount::default(),
                        });
                        self.stream_index.insert(key, index);
                        index
                    }
                };
                let stream = &mut self.streams[index as usize];
                if stream.bytes + u64::from(captured) > self.limits.stream_bytes {
                    stream.dropped.add(data.len());
                    self.statement.dropped.stream_bytes.add(data.len());
                    return None;
                }
                stream.packets += 1;
                stream.bytes += u64::from(captured);
                Some(index)
            }
        };
        self.statement.packets += 1;
        self.statement.captured_bytes += u64::from(captured);
        Some(Packet {
            interface,
            offset,
            timestamp,
            original_len,
            data,
            stream,
        })
    }
}

/// The classic pcap file header a [`Writer`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FileOptions {
    pub link_type: LinkType,
    /// Must not be 0; every packet's captured length must be at most this.
    pub snap_len: u32,
    pub resolution: Resolution,
    /// FCS length in 16-bit words (0 to 15), written with the P flag.
    pub fcs_words: Option<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("a pcap snapshot length must not be 0")]
    ZeroSnapLen,
    #[error("an FCS length of {words} 16-bit words does not fit the 4-bit field")]
    BadFcsLength { words: u8 },
    #[error("more than {limit} packets")]
    PacketLimit { limit: u64 },
    #[error("the file would pass the {limit}-byte limit")]
    FileLimit { limit: u64 },
    #[error("a captured length of {len} is over the {limit}-byte limit")]
    OversizePacket { len: usize, limit: u32 },
    #[error("a captured length of {len} is over the snapshot length {snap_len}")]
    OverSnapLen { len: usize, snap_len: u32 },
    #[error("original length {original} is under captured length {captured}")]
    OriginalShorterThanCaptured { captured: usize, original: u32 },
    #[error("timestamp {secs}.{nanos:09} does not fit a pcap record")]
    TimestampOutOfRange { secs: i64, nanos: u32 },
    #[error("the packet at offset {offset} has no timestamp")]
    MissingTimestamp { offset: u64 },
    #[error("packets have {first} and {other}; a pcap file has one link type")]
    MixedLinkTypes { first: LinkType, other: LinkType },
    #[error("packets disagree on the FCS length; a pcap file states one")]
    MixedFcs,
    /// A pcapng `if_fcslen` other than 0. The draft calls the value a count
    /// of bits and its example reads as octets, so no pcap FCS length in
    /// 16-bit words can be chosen without guessing.
    #[error(
        "pcapng if_fcslen {if_fcslen} has no unambiguous pcap FCS length (the draft gives it \
         in bits and its example in octets)"
    )]
    FcsNotRepresentable { if_fcslen: u8 },
    #[error("the capture has no interface to take a link type from")]
    NoInterface,
}

/// Writes a little-endian pcap 2.4 file. Enforces the same packet and file
/// budgets the reader does, so its output reads back under the same limits.
pub struct Writer<W: Write> {
    out: W,
    options: FileOptions,
    limits: Limits,
    packets: u64,
    written: u64,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, options: FileOptions, limits: Limits) -> Result<Self, WriteError> {
        if options.snap_len == 0 {
            return Err(WriteError::ZeroSnapLen);
        }
        let mut link_field = u32::from(options.link_type.0);
        if let Some(words) = options.fcs_words {
            if words > MAX_FCS_WORDS {
                return Err(WriteError::BadFcsLength { words });
            }
            link_field |= LINK_FCS_PRESENT | (u32::from(words) << LINK_FCS_SHIFT);
        }
        if FILE_HEADER_BYTES as u64 > limits.file_bytes {
            return Err(WriteError::FileLimit {
                limit: limits.file_bytes,
            });
        }
        let mut header = [0u8; FILE_HEADER_BYTES];
        header[0..4].copy_from_slice(&options.resolution.magic().to_le_bytes());
        header[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
        header[6..8].copy_from_slice(&VERSION_MINOR.to_le_bytes());
        // Reserved1 and Reserved2 stay zero.
        header[16..20].copy_from_slice(&options.snap_len.to_le_bytes());
        header[20..24].copy_from_slice(&link_field.to_le_bytes());
        out.write_all(&header)?;
        Ok(Self {
            out,
            options,
            limits,
            packets: 0,
            written: FILE_HEADER_BYTES as u64,
        })
    }

    pub fn options(&self) -> &FileOptions {
        &self.options
    }

    /// Writes one packet record. The original length must be at least the
    /// captured length (the draft allows less only when copying a file; see
    /// [`write_pcap`]).
    pub fn packet(
        &mut self,
        timestamp: Timestamp,
        original_len: u32,
        data: &[u8],
    ) -> Result<(), WriteError> {
        if (original_len as usize) < data.len() {
            return Err(WriteError::OriginalShorterThanCaptured {
                captured: data.len(),
                original: original_len,
            });
        }
        self.record(timestamp, original_len, data)
    }

    fn record(
        &mut self,
        timestamp: Timestamp,
        original_len: u32,
        data: &[u8],
    ) -> Result<(), WriteError> {
        if self.packets >= self.limits.packets {
            return Err(WriteError::PacketLimit {
                limit: self.limits.packets,
            });
        }
        if data.len() > self.limits.packet_bytes as usize {
            return Err(WriteError::OversizePacket {
                len: data.len(),
                limit: self.limits.packet_bytes,
            });
        }
        if data.len() > self.options.snap_len as usize {
            return Err(WriteError::OverSnapLen {
                len: data.len(),
                snap_len: self.options.snap_len,
            });
        }
        let out_of_range = WriteError::TimestampOutOfRange {
            secs: timestamp.secs,
            nanos: timestamp.nanos,
        };
        let Ok(secs) = u32::try_from(timestamp.secs) else {
            return Err(out_of_range);
        };
        if timestamp.nanos >= 1_000_000_000 {
            return Err(out_of_range);
        }
        let fraction = match self.options.resolution {
            Resolution::Micros => timestamp.nanos / 1000,
            Resolution::Nanos => timestamp.nanos,
        };
        let size = (RECORD_HEADER_BYTES + data.len()) as u64;
        if self.written + size > self.limits.file_bytes {
            return Err(WriteError::FileLimit {
                limit: self.limits.file_bytes,
            });
        }
        let mut header = [0u8; RECORD_HEADER_BYTES];
        header[0..4].copy_from_slice(&secs.to_le_bytes());
        header[4..8].copy_from_slice(&fraction.to_le_bytes());
        header[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&original_len.to_le_bytes());
        self.out.write_all(&header)?;
        self.out.write_all(data)?;
        self.packets += 1;
        self.written += size;
        Ok(())
    }

    pub fn finish(mut self) -> Result<W, WriteError> {
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Writes `pcap`'s kept packets as a pcap file in `resolution`, in packet
/// order. The link type and FCS length come from the packets' interfaces,
/// which must agree. A pcap FCS length (P flag) is copied; a pcapng
/// `if_fcslen` of 0 is written as the P flag with 0 words, and any other
/// `if_fcslen` is refused with [`WriteError::FcsNotRepresentable`] rather
/// than dropped, since the FCS bytes would then read as payload. The
/// snapshot length is the largest of theirs (0 counts
/// as [`MAX_SNAP_LEN`]) or the largest captured length, whichever is larger.
/// Original lengths are copied as found, as the draft allows when copying a
/// file. Microseconds cut finer timestamps.
pub fn write_pcap<W: Write>(
    pcap: &Pcap<'_>,
    resolution: Resolution,
    out: W,
    limits: Limits,
) -> Result<W, WriteError> {
    let mut chosen: Option<&Interface> = None;
    let mut snap_len = 0u32;
    let mut largest = 0usize;
    for packet in &pcap.packets {
        let interface = pcap
            .interfaces
            .get(packet.interface as usize)
            .ok_or(WriteError::NoInterface)?;
        if let Some(first) = chosen {
            if first.link_type != interface.link_type {
                return Err(WriteError::MixedLinkTypes {
                    first: first.link_type,
                    other: interface.link_type,
                });
            }
            if first.fcs != interface.fcs {
                return Err(WriteError::MixedFcs);
            }
        } else {
            chosen = Some(interface);
        }
        let interface_snap = if interface.snap_len == 0 {
            MAX_SNAP_LEN
        } else {
            interface.snap_len
        };
        snap_len = snap_len.max(interface_snap);
        largest = largest.max(packet.data.len());
    }
    let interface = chosen
        .or_else(|| pcap.interfaces.first())
        .ok_or(WriteError::NoInterface)?;
    if snap_len == 0 {
        snap_len = if interface.snap_len == 0 {
            MAX_SNAP_LEN
        } else {
            interface.snap_len
        };
    }
    let snap_len = snap_len.max(u32::try_from(largest).unwrap_or(u32::MAX));
    let options = FileOptions {
        link_type: interface.link_type,
        snap_len,
        resolution,
        fcs_words: match interface.fcs {
            Some(Fcs::Words16(words)) => Some(words),
            // Zero is zero in either unit: the capture states it has no FCS.
            Some(Fcs::IfFcslen(0)) => Some(0),
            Some(Fcs::IfFcslen(if_fcslen)) => {
                return Err(WriteError::FcsNotRepresentable { if_fcslen });
            }
            None => None,
        },
    };
    let mut writer = Writer::new(out, options, limits)?;
    for packet in &pcap.packets {
        let timestamp = packet.timestamp.ok_or(WriteError::MissingTimestamp {
            offset: packet.offset,
        })?;
        writer.record(timestamp, packet.original_len, packet.data)?;
    }
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netcap::{Endpoint, Transport};
    use crate::test_mutations as mutations;
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr};

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("../../tests/fixtures/netcap/", $name))
        };
    }

    const GOLDEN_PCAP: &[u8] = fixture!("golden.pcap");
    const GOLDEN_PCAPNG: &[u8] = fixture!("golden.pcapng");
    const MULTI: &[u8] = fixture!("multi_section.pcapng");
    const NANOS_BE: &[u8] = fixture!("nanos_be.pcap");

    /// golden.pcap: (record offset, captured, original, seconds, nanos), as
    /// make_fixtures.py prints and writes them.
    const GOLDEN_RECORDS: [(usize, usize, u32, i64, u32); 5] = [
        (24, 54, 54, 1_700_000_000, 1_000),
        (94, 60, 60, 1_700_000_000, 250_000),
        (170, 72, 72, 1_700_000_000, 10_000_000),
        (258, 128, 177, 1_700_000_001, 500_000_000),
        (402, 42, 42, 1_700_000_002, 999_999_000),
    ];

    /// (offset, length, holds a packet) for every block make_fixtures.py
    /// printed.
    const GOLDEN_BLOCKS: [(usize, usize, bool); 10] = [
        (0, 72, false),
        (72, 40, false),
        (112, 16, false),
        (128, 88, true),
        (216, 92, true),
        (308, 196, false),
        (504, 132, true),
        (636, 160, true),
        (796, 76, true),
        (872, 24, false),
    ];

    const MULTI_BLOCKS: [(usize, usize, bool); 13] = [
        (0, 28, false),
        (28, 52, false),
        (80, 32, false),
        (112, 84, true),
        (196, 92, true),
        (288, 36, false),
        (324, 20, false),
        (344, 48, false),
        (392, 20, false),
        (412, 52, true),
        (464, 20, false),
        (484, 48, true),
        (532, 88, true),
    ];

    fn open(bytes: &[u8]) -> Result<Pcap<'_>, PcapError> {
        Reader::open(bytes, Limits::DEFAULT, Cancellation::NEVER)
    }

    fn open_with(bytes: &[u8], change: fn(&mut Limits)) -> Result<Pcap<'_>, PcapError> {
        let mut limits = Limits::DEFAULT;
        change(&mut limits);
        Reader::open(bytes, limits, Cancellation::NEVER)
    }

    fn rewrite(pcap: &Pcap<'_>, resolution: Resolution) -> Result<Vec<u8>, WriteError> {
        write_pcap(pcap, resolution, Vec::new(), Limits::DEFAULT)
    }

    fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn edited(bytes: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut out = bytes.to_vec();
        edit(&mut out);
        out
    }

    fn keys(pcap: &Pcap<'_>) -> Vec<String> {
        pcap.streams.iter().map(|s| s.key.to_string()).collect()
    }

    fn ts(secs: i64, nanos: u32) -> Option<Timestamp> {
        Some(Timestamp { secs, nanos })
    }

    #[test]
    fn golden_pcap_reads_every_record() {
        let pcap = open(GOLDEN_PCAP).unwrap();
        assert_eq!(
            pcap.format,
            Format::Pcap {
                byte_order: ByteOrder::Little,
                resolution: Resolution::Micros,
                major: 2,
                minor: 4,
            }
        );
        assert_eq!(
            pcap.interfaces,
            vec![Interface {
                section: 0,
                id: 0,
                offset: 0,
                link_type: LinkType::ETHERNET,
                snap_len: 128,
                fcs: None,
                resolution: TsResolution::Decimal(6),
                ts_offset: 0,
                name: None,
                description: None,
            }]
        );
        assert!(pcap.sections.is_empty() && pcap.secrets.is_empty());
        assert_eq!(pcap.packets.len(), GOLDEN_RECORDS.len());
        for (packet, &(offset, captured, original, secs, nanos)) in
            pcap.packets.iter().zip(&GOLDEN_RECORDS)
        {
            assert_eq!(packet.interface, 0);
            assert_eq!(packet.offset, offset as u64);
            assert_eq!(packet.timestamp, ts(secs, nanos));
            assert_eq!(packet.original_len, original);
            assert_eq!(
                packet.data,
                &GOLDEN_PCAP[offset + 16..offset + 16 + captured]
            );
        }
        // Both directions of the TCP handshake share stream 0; ARP has none.
        let streams: Vec<_> = pcap.packets.iter().map(|p| p.stream).collect();
        assert_eq!(streams, [Some(0), Some(0), Some(1), Some(2), None]);
        assert_eq!(
            keys(&pcap),
            [
                "tcp 10.0.2.15:49152 <-> 192.0.2.10:443",
                "udp 10.0.2.3:53 <-> 10.0.2.15:53000",
                "tcp [2001:db8::15]:50000 <-> [2001:db8::80]:80",
            ]
        );
        let per_stream: Vec<_> = pcap.streams.iter().map(|s| (s.packets, s.bytes)).collect();
        assert_eq!(per_stream, [(2, 114), (1, 72), (1, 128)]);
        assert_eq!(
            pcap.statement,
            Statement {
                packet_records: 5,
                packets: 5,
                captured_bytes: 356,
                skipped_blocks: 0,
                dropped: Drops::default(),
            }
        );
        assert!(pcap.is_complete());
        assert!(pcap.diagnostics.is_empty(), "{:?}", pcap.diagnostics);
    }

    #[test]
    fn golden_pcap_rewrites_byte_equal() {
        let pcap = open(GOLDEN_PCAP).unwrap();
        assert_eq!(rewrite(&pcap, Resolution::Micros).unwrap(), GOLDEN_PCAP);

        // The same bytes through the packet-at-a-time API.
        let options = FileOptions {
            link_type: LinkType::ETHERNET,
            snap_len: 128,
            resolution: Resolution::Micros,
            fcs_words: None,
        };
        let mut writer = Writer::new(Vec::new(), options, Limits::DEFAULT).unwrap();
        for packet in &pcap.packets {
            writer
                .packet(packet.timestamp.unwrap(), packet.original_len, packet.data)
                .unwrap();
        }
        assert_eq!(writer.finish().unwrap(), GOLDEN_PCAP);
    }

    #[test]
    fn golden_pcapng_holds_the_golden_pcap_packets() {
        let pcap = open(GOLDEN_PCAPNG).unwrap();
        let classic = open(GOLDEN_PCAP).unwrap();
        assert_eq!(pcap.format, Format::Pcapng);
        assert_eq!(
            pcap.sections,
            vec![Section {
                offset: 0,
                byte_order: ByteOrder::Little,
                major: 1,
                minor: 0,
                section_length: None,
                hardware: None,
                os: None,
                user_application: Some("make_fixtures.py".into()),
            }]
        );
        assert_eq!(pcap.interfaces.len(), 1);
        let interface = &pcap.interfaces[0];
        assert_eq!(
            (interface.offset, interface.link_type, interface.snap_len),
            (72, LinkType::ETHERNET, 128)
        );
        assert_eq!(interface.name.as_deref(), Some("eth0"));
        assert_eq!(interface.resolution, TsResolution::Decimal(6));

        let offsets: Vec<_> = pcap.packets.iter().map(|p| p.offset).collect();
        let expected: Vec<_> = GOLDEN_BLOCKS
            .iter()
            .filter(|block| block.2)
            .map(|block| block.0 as u64)
            .collect();
        assert_eq!(offsets, expected);
        for (ng, pcap_packet) in pcap.packets.iter().zip(&classic.packets) {
            assert_eq!(ng.timestamp, pcap_packet.timestamp);
            assert_eq!(ng.original_len, pcap_packet.original_len);
            assert_eq!(ng.data, pcap_packet.data);
            assert_eq!(ng.stream, pcap_packet.stream);
        }
        assert_eq!(keys(&pcap), keys(&classic));

        assert_eq!(pcap.secrets.len(), 1);
        let secrets = &pcap.secrets[0];
        assert_eq!(
            (secrets.section, secrets.offset, secrets.secrets_type),
            (0, 308, SECRETS_TLS_KEY_LOG)
        );
        assert_eq!(secrets.data.len(), 176);
        assert!(secrets.data.starts_with(b"CLIENT_RANDOM 00112233"));
        assert!(secrets.data.ends_with(b"e1f0\n"));

        // The Name Resolution and Interface Statistics Blocks are skipped.
        assert_eq!(pcap.statement.skipped_blocks, 2);
        assert_eq!(pcap.statement.packet_records, 5);
        assert!(pcap.is_complete());
        assert!(pcap.diagnostics.is_empty(), "{:?}", pcap.diagnostics);

        assert_eq!(rewrite(&pcap, Resolution::Micros).unwrap(), GOLDEN_PCAP);
    }

    #[test]
    fn multi_section_pcapng_resets_interfaces_per_section() {
        let pcap = open(MULTI).unwrap();
        let sections: Vec<_> = pcap
            .sections
            .iter()
            .map(|s| (s.offset, s.byte_order, s.minor, s.os.as_deref()))
            .collect();
        assert_eq!(
            sections,
            [
                (0, ByteOrder::Big, 2, None),
                (344, ByteOrder::Little, 0, Some("fixture os")),
            ]
        );
        let interfaces: Vec<_> = pcap
            .interfaces
            .iter()
            .map(|i| {
                (
                    i.section,
                    i.id,
                    i.offset,
                    i.link_type,
                    i.snap_len,
                    i.resolution,
                    i.ts_offset,
                )
            })
            .collect();
        assert_eq!(
            interfaces,
            [
                (0, 0, 28, LinkType::RAW, 0, TsResolution::Decimal(9), 1000),
                (
                    0,
                    1,
                    80,
                    LinkType::LINUX_SLL2,
                    65535,
                    TsResolution::Binary(10),
                    0
                ),
                (1, 0, 392, LinkType::NULL, 96, TsResolution::Decimal(6), 0),
                (1, 1, 464, LinkType(147), 64, TsResolution::Decimal(6), 0),
            ]
        );
        assert_eq!(pcap.interfaces[0].name.as_deref(), Some("raw0"));

        let packets: Vec<_> = pcap
            .packets
            .iter()
            .map(|p| (p.interface, p.offset, p.timestamp, p.data.len()))
            .collect();
        assert_eq!(
            packets,
            [
                // 3,584 units of 2^-10 s.
                (1, 112, ts(3, 500_000_000), 52),
                // 5,000,000,123 ns plus if_tsoffset 1000 s.
                (0, 196, ts(1005, 123), 60),
                // A Simple Packet Block has no timestamp.
                (2, 412, None, 36),
                (3, 484, ts(6, 0), 16),
                (2, 532, ts(7, 1_000), 54),
            ]
        );
        assert_eq!(pcap.packets[3].data, &(0u8..16).collect::<Vec<_>>()[..]);
        let streams: Vec<_> = pcap.packets.iter().map(|p| p.stream).collect();
        assert_eq!(streams, [Some(0), Some(1), Some(2), None, Some(3)]);
        assert_eq!(
            keys(&pcap),
            [
                "udp 10.1.1.1:5353 <-> 224.0.0.251:5353",
                "tcp [2001:db8::1]:443 <-> [2001:db8::2]:51000",
                "udp 192.0.2.1:1000 <-> 192.0.2.2:2000",
                "udp [2001:db8::a]:53 <-> [2001:db8::b]:5300",
            ]
        );
        assert_eq!(
            pcap.diagnostics,
            [
                Diagnostic::UnknownInterface {
                    offset: 288,
                    block_type: BLOCK_ENHANCED_PACKET,
                    interface: 7,
                },
                Diagnostic::UndecodedLinkType {
                    interface: 3,
                    link_type: LinkType(147),
                },
            ]
        );
        // The packet for a missing interface and the Custom Block.
        assert_eq!(pcap.statement.skipped_blocks, 2);
        assert_eq!(pcap.statement.packet_records, 5);
        assert!(pcap.is_complete());
    }

    #[test]
    fn big_endian_nanosecond_pcap_round_trips() {
        let pcap = open(NANOS_BE).unwrap();
        assert_eq!(
            pcap.format,
            Format::Pcap {
                byte_order: ByteOrder::Big,
                resolution: Resolution::Nanos,
                major: 2,
                minor: 4,
            }
        );
        assert_eq!(pcap.interfaces[0].link_type, LinkType::LINUX_SLL);
        assert_eq!(pcap.interfaces[0].resolution, TsResolution::Decimal(9));
        let packets: Vec<_> = pcap
            .packets
            .iter()
            .map(|p| (p.offset, p.timestamp, p.data.len(), p.stream))
            .collect();
        assert_eq!(
            packets,
            [
                (24, ts(1_700_000_100, 999_999_999), 56, Some(0)),
                (96, ts(1_700_000_101, 0), 44, None),
            ]
        );
        assert_eq!(keys(&pcap), ["tcp 172.16.0.5:3389 <-> 172.16.0.9:61000"]);

        let written = rewrite(&pcap, Resolution::Nanos).unwrap();
        assert_eq!(&written[..4], &MAGIC_NANOS.to_le_bytes());
        let back = open(&written).unwrap();
        assert_eq!(
            back.format,
            Format::Pcap {
                byte_order: ByteOrder::Little,
                resolution: Resolution::Nanos,
                major: 2,
                minor: 4,
            }
        );
        assert_eq!(back.packets.len(), 2);
        for (a, b) in back.packets.iter().zip(&pcap.packets) {
            assert_eq!(
                (a.timestamp, a.original_len, a.data),
                (b.timestamp, b.original_len, b.data)
            );
        }
        // Microseconds cut the nanoseconds.
        let micros = open(&rewrite(&pcap, Resolution::Micros).unwrap())
            .unwrap()
            .packets[0]
            .timestamp;
        assert_eq!(micros, ts(1_700_000_100, 999_999_000));
    }

    /// Every prefix of a pcap file: records wholly inside it are kept and
    /// reading says where the cut record starts.
    #[test]
    fn pcap_truncation_at_every_record() {
        let golden: Vec<_> = GOLDEN_RECORDS
            .iter()
            .map(|&(offset, captured, ..)| (offset, RECORD_HEADER_BYTES + captured, true))
            .collect();
        check_prefixes(GOLDEN_PCAP, FILE_HEADER_BYTES, &golden);
        check_prefixes(
            NANOS_BE,
            FILE_HEADER_BYTES,
            &[(24, 72, true), (96, 60, true)],
        );
    }

    #[test]
    fn pcapng_truncation_at_every_block() {
        check_prefixes(GOLDEN_PCAPNG, 72, &GOLDEN_BLOCKS[1..]);
        check_prefixes(MULTI, 28, &MULTI_BLOCKS[1..]);
    }

    fn check_prefixes(bytes: &[u8], header: usize, records: &[(usize, usize, bool)]) {
        assert_eq!(records.first().map(|r| r.0), Some(header));
        assert_eq!(records.last().map(|r| r.0 + r.1), Some(bytes.len()));
        for cut in 0..bytes.len() {
            let prefix = &bytes[..cut];
            if cut < header {
                let error = open(prefix).unwrap_err();
                if cut < 4 {
                    assert!(matches!(error, PcapError::NotCapture), "cut {cut}: {error}");
                } else {
                    assert!(
                        matches!(error, PcapError::HeaderTruncated),
                        "cut {cut}: {error}"
                    );
                }
                continue;
            }
            let pcap = open(prefix).unwrap_or_else(|error| panic!("cut {cut}: {error}"));
            let whole = records.iter().filter(|r| r.2 && r.0 + r.1 <= cut).count();
            assert_eq!(pcap.packets.len(), whole, "cut {cut}");
            let cut_record = records.iter().find(|r| r.0 < cut && cut < r.0 + r.1);
            match cut_record {
                Some(record) => assert_eq!(
                    pcap.completeness,
                    Completeness::Truncated {
                        offset: record.0 as u64
                    },
                    "cut {cut}"
                ),
                None => assert_eq!(pcap.completeness, Completeness::Complete, "cut {cut}"),
            }
        }
    }

    #[test]
    fn bad_pcap_link_type_fields() {
        let with_link = |field: u32| edited(GOLDEN_PCAP, |b| put_u32(b, 20, field));
        // Reserved3 (bits 16-25) and R (bit 27) must be zero.
        for field in [0x0001_0001, 0x0200_0001, 0x0800_0001, 0x03FF_0001] {
            let bytes = with_link(field);
            match open(&bytes) {
                Err(PcapError::BadLinkTypeField { field: found }) => assert_eq!(found, field),
                other => panic!("{field:#x}: {other:?}"),
            }
        }

        // P flag with a 2-word (4-octet) FCS: read, and written back as found.
        let bytes = with_link(0x2400_0001);
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces[0].fcs, Some(Fcs::Words16(2)));
        assert_eq!(pcap.interfaces[0].link_type, LinkType::ETHERNET);
        assert_eq!(rewrite(&pcap, Resolution::Micros).unwrap(), bytes);

        // FCS bits without the P flag: the length is unknown.
        let bytes = with_link(0x2000_0001);
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces[0].fcs, None);
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::FcsLengthWithoutFlag { field: 0x2000_0001 }]
        );

        // A link type the reader does not decode keeps its packets.
        let bytes = with_link(147);
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), 5);
        assert!(pcap.streams.is_empty());
        assert!(pcap.packets.iter().all(|p| p.stream.is_none()));
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::UndecodedLinkType {
                interface: 0,
                link_type: LinkType(147),
            }]
        );
    }

    #[test]
    fn pcapng_link_types_and_writer_link_rules() {
        // The IDB's Reserved field must be ignored.
        let bytes = edited(GOLDEN_PCAPNG, |b| put_u16(b, 72 + 10, 0xBEEF));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), 5);
        assert!(pcap.diagnostics.is_empty());

        // A pcap file has one link type.
        let multi = open(MULTI).unwrap();
        match rewrite(&multi, Resolution::Nanos) {
            Err(WriteError::MixedLinkTypes { first, other }) => {
                assert_eq!((first, other), (LinkType::LINUX_SLL2, LinkType::RAW));
            }
            other => panic!("{other:?}"),
        }
        // ... and one FCS length.
        let mut mixed = open(GOLDEN_PCAPNG).unwrap();
        let mut second = mixed.interfaces[0].clone();
        second.fcs = Some(Fcs::IfFcslen(4));
        mixed.interfaces.push(second);
        mixed.packets[1].interface = 1;
        assert!(matches!(
            rewrite(&mixed, Resolution::Micros),
            Err(WriteError::MixedFcs)
        ));

        // A pcapng if_fcslen is never dropped: 0 is written as the P flag
        // with no FCS words, and any other value is refused with its reason.
        let mut stated = open(GOLDEN_PCAPNG).unwrap();
        stated.interfaces[0].fcs = Some(Fcs::IfFcslen(4));
        match rewrite(&stated, Resolution::Micros) {
            Err(error @ WriteError::FcsNotRepresentable { if_fcslen: 4 }) => {
                assert!(error.to_string().contains("if_fcslen 4"), "{error}");
            }
            other => panic!("{other:?}"),
        }
        stated.interfaces[0].fcs = Some(Fcs::IfFcslen(0));
        let written = rewrite(&stated, Resolution::Micros).unwrap();
        let link_field = u32::from_le_bytes(written[20..24].try_into().unwrap());
        assert_eq!(
            link_field,
            LINK_FCS_PRESENT | u32::from(LinkType::ETHERNET.0)
        );
        let reread = open(&written).unwrap();
        assert_eq!(reread.interfaces[0].fcs, Some(Fcs::Words16(0)));
        assert_eq!(reread.packets.len(), stated.packets.len());
        // Without an FCS statement the P flag stays clear.
        stated.interfaces[0].fcs = None;
        let written = rewrite(&stated, Resolution::Micros).unwrap();
        assert_eq!(
            &written[20..24],
            &u32::from(LinkType::ETHERNET.0).to_le_bytes()
        );

        let options = |fcs_words| FileOptions {
            link_type: LinkType::ETHERNET,
            snap_len: 128,
            resolution: Resolution::Micros,
            fcs_words,
        };
        assert!(matches!(
            Writer::new(Vec::new(), options(Some(16)), Limits::DEFAULT),
            Err(WriteError::BadFcsLength { words: 16 })
        ));
        let header = Writer::new(Vec::new(), options(Some(15)), Limits::DEFAULT)
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(&header[20..24], &0xF400_0001u32.to_le_bytes());
    }

    #[test]
    fn pcap_oversize_and_inconsistent_lengths() {
        // A captured length past the packet budget ends reading there.
        let bytes = edited(GOLDEN_PCAP, |b| put_u32(b, 170 + 8, u32::MAX));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), 2);
        assert_eq!(
            pcap.completeness,
            Completeness::Corrupt {
                error: RecordError::OversizePacket {
                    offset: 170,
                    len: u32::MAX,
                    limit: 262_144,
                },
            }
        );
        let pcap = open_with(GOLDEN_PCAP, |l| l.packet_bytes = 100).unwrap();
        assert_eq!(pcap.packets.len(), 3);
        assert!(matches!(
            pcap.completeness,
            Completeness::Corrupt {
                error: RecordError::OversizePacket {
                    offset: 258,
                    len: 128,
                    limit: 100
                }
            }
        ));
        // Under the budget but past the end of the file: truncated.
        let bytes = edited(GOLDEN_PCAP, |b| put_u32(b, 402 + 8, 1000));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), 4);
        assert_eq!(pcap.completeness, Completeness::Truncated { offset: 402 });

        // Original under captured is kept as found and copied as found.
        let bytes = edited(GOLDEN_PCAP, |b| put_u32(b, 24 + 12, 10));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets[0].original_len, 10);
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::OriginalShorterThanCaptured {
                offset: 24,
                captured: 54,
                original: 10,
            }]
        );
        assert_eq!(rewrite(&pcap, Resolution::Micros).unwrap(), bytes);

        // Snapshot length 0, and a packet over the snapshot length.
        let bytes = edited(GOLDEN_PCAP, |b| put_u32(b, 16, 0));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.diagnostics, [Diagnostic::ZeroSnapLen]);
        let bytes = edited(GOLDEN_PCAP, |b| put_u32(b, 16, 64));
        let pcap = open(&bytes).unwrap();
        assert_eq!(
            pcap.diagnostics,
            [
                Diagnostic::CapturedOverSnapLen {
                    offset: 170,
                    captured: 72,
                    snap_len: 64,
                },
                Diagnostic::CapturedOverSnapLen {
                    offset: 258,
                    captured: 128,
                    snap_len: 64,
                },
            ]
        );
        assert_eq!(pcap.packets.len(), 5);
        // Rewritten, the snapshot length covers the largest packet.
        let written = rewrite(&pcap, Resolution::Micros).unwrap();
        assert_eq!(&written[16..20], &128u32.to_le_bytes());

        // A microsecond fraction of a second or more carries into seconds.
        let bytes = edited(GOLDEN_PCAP, |b| put_u32(b, 24 + 4, 1_500_000));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets[0].timestamp, ts(1_700_000_001, 500_000_000));
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::TimestampFractionOverflow {
                offset: 24,
                fraction: 1_500_000,
            }]
        );
    }

    #[test]
    fn pcapng_oversize_and_inconsistent_lengths() {
        // Block framing faults stop reading at the block.
        for (len, expected) in [
            (
                0xFFFF_FFF0,
                RecordError::OversizeBlock {
                    offset: 216,
                    block_type: BLOCK_ENHANCED_PACKET,
                    len: 0xFFFF_FFF0,
                    limit: 16 * 1024 * 1024,
                },
            ),
            (
                90,
                RecordError::BadBlockLength {
                    offset: 216,
                    block_type: BLOCK_ENHANCED_PACKET,
                    len: 90,
                },
            ),
            (
                8,
                RecordError::BadBlockLength {
                    offset: 216,
                    block_type: BLOCK_ENHANCED_PACKET,
                    len: 8,
                },
            ),
            (
                88,
                RecordError::LengthMismatch {
                    offset: 216,
                    block_type: BLOCK_ENHANCED_PACKET,
                    leading: 88,
                    trailing: 0,
                },
            ),
        ] {
            let bytes = edited(GOLDEN_PCAPNG, |b| put_u32(b, 216 + 4, len));
            let pcap = open(&bytes).unwrap();
            assert_eq!(pcap.packets.len(), 1, "{len}");
            assert_eq!(pcap.completeness, Completeness::Corrupt { error: expected });
        }
        let bytes = edited(GOLDEN_PCAPNG, |b| put_u32(b, 216 + 92 - 4, 96));
        assert_eq!(
            open(&bytes).unwrap().completeness,
            Completeness::Corrupt {
                error: RecordError::LengthMismatch {
                    offset: 216,
                    block_type: BLOCK_ENHANCED_PACKET,
                    leading: 92,
                    trailing: 96,
                },
            }
        );

        // A captured length past its block skips only that block.
        let bytes = edited(GOLDEN_PCAPNG, |b| put_u32(b, 216 + 20, 200));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), 4);
        assert!(pcap.is_complete());
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::MalformedBlock {
                offset: 216,
                block_type: BLOCK_ENHANCED_PACKET,
                problem: BlockProblem::PacketBeyondBlock { captured: 200 },
            }]
        );
        let pcap = open_with(GOLDEN_PCAPNG, |l| l.packet_bytes = 100).unwrap();
        assert_eq!(pcap.packets.len(), 4);
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::MalformedBlock {
                offset: 636,
                block_type: BLOCK_ENHANCED_PACKET,
                problem: BlockProblem::OversizePacket {
                    captured: 128,
                    limit: 100,
                },
            }]
        );

        // An option running past its block: the interface stays, with the
        // options before it.
        let bytes = edited(GOLDEN_PCAPNG, |b| put_u16(b, 72 + 18, 0x0100));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces.len(), 1);
        assert_eq!(pcap.interfaces[0].name, None);
        assert_eq!(pcap.packets.len(), 5);
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::MalformedOption {
                offset: 72,
                block_type: BLOCK_INTERFACE,
                code: Some(OPT_IF_NAME),
                problem: OptionProblem::BeyondBlock { len: 256 },
            }]
        );
        // A fixed-length option of the wrong length is ignored alone.
        let bytes = edited(GOLDEN_PCAPNG, |b| put_u16(b, 72 + 26, 2));
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces[0].name.as_deref(), Some("eth0"));
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::MalformedOption {
                offset: 72,
                block_type: BLOCK_INTERFACE,
                code: Some(OPT_IF_TSRESOL),
                problem: OptionProblem::BadLength {
                    len: 2,
                    expected: 1,
                },
            }]
        );
        // An if_tsresol too fine for 64-bit units falls back to microseconds.
        let bytes = edited(GOLDEN_PCAPNG, |b| b[72 + 28] = 20);
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces[0].resolution, TsResolution::MICROS);
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::BadTimestampResolution {
                offset: 72,
                value: 20,
            }]
        );

        // Secrets running past their block.
        let bytes = edited(GOLDEN_PCAPNG, |b| put_u32(b, 308 + 12, 1000));
        let pcap = open(&bytes).unwrap();
        assert!(pcap.secrets.is_empty());
        assert_eq!(pcap.packets.len(), 5);
        assert_eq!(
            pcap.diagnostics,
            [Diagnostic::MalformedBlock {
                offset: 308,
                block_type: BLOCK_DECRYPTION_SECRETS,
                problem: BlockProblem::SecretsBeyondBlock { len: 1000 },
            }]
        );
        for change in [
            (|l: &mut Limits| l.secrets_bytes = 175) as fn(&mut Limits),
            |l: &mut Limits| l.secrets = 0,
        ] {
            let pcap = open_with(GOLDEN_PCAPNG, change).unwrap();
            assert!(pcap.secrets.is_empty());
            assert_eq!(
                pcap.diagnostics,
                [Diagnostic::SecretsDropped {
                    offset: 308,
                    len: 176,
                }]
            );
        }

        // A Simple Packet Block in a section with two interfaces belongs to
        // interface 0 of that section (draft-ietf-opsawg-pcapng-03 sections
        // 4 and 4.4), here global interface 2, not to the later one.
        let mut bytes = MULTI[..412].to_vec();
        bytes.extend_from_slice(&MULTI[464..484]); // the second interface
        bytes.extend_from_slice(&MULTI[412..464]); // then the simple packet
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces.len(), 4);
        assert_eq!((pcap.interfaces[2].section, pcap.interfaces[2].id), (1, 0));
        assert_eq!((pcap.interfaces[3].section, pcap.interfaces[3].id), (1, 1));
        let packets: Vec<_> = pcap
            .packets
            .iter()
            .map(|p| (p.interface, p.offset, p.timestamp, p.original_len))
            .collect();
        assert_eq!(
            packets,
            [
                (1, 112, ts(3, 500_000_000), 52),
                (0, 196, ts(1005, 123), 60),
                (2, 432, None, 36),
            ]
        );
        assert_eq!(pcap.packets[2].data, &MULTI[424..460]);
        assert_eq!(pcap.statement.packet_records, 3);
        // Only the packet for a missing interface and the Custom Block.
        assert_eq!(pcap.statement.skipped_blocks, 2);
        assert!(
            !pcap
                .diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::MalformedBlock { offset: 432, .. })),
            "{:?}",
            pcap.diagnostics
        );
        assert!(pcap.is_complete());

        // A section with no interface still has nothing to attribute it to.
        let mut bytes = MULTI[..392].to_vec();
        bytes.extend_from_slice(&MULTI[412..464]);
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), 2);
        assert_eq!(
            pcap.diagnostics.last(),
            Some(&Diagnostic::UnknownInterface {
                offset: 392,
                block_type: BLOCK_SIMPLE_PACKET,
                interface: 0,
            })
        );
    }

    #[test]
    fn bad_file_headers() {
        assert!(matches!(open(b""), Err(PcapError::NotCapture)));
        assert!(matches!(open(b"\xd4\xc3\xb2"), Err(PcapError::NotCapture)));
        assert!(matches!(open(&[0u8; 64]), Err(PcapError::NotCapture)));
        let modified = edited(GOLDEN_PCAP, |b| put_u32(b, 0, MAGIC_MODIFIED));
        assert!(matches!(
            open(&modified),
            Err(PcapError::UnsupportedMagic { .. })
        ));
        for (major, minor) in [(3, 0), (2, 2), (2, 5), (1, 4)] {
            let bytes = edited(GOLDEN_PCAP, |b| {
                put_u16(b, 4, major);
                put_u16(b, 6, minor);
            });
            match open(&bytes) {
                Err(PcapError::UnsupportedVersion { major: a, minor: b }) => {
                    assert_eq!((a, b), (major, minor));
                }
                other => panic!("{major}.{minor}: {other:?}"),
            }
        }
        let minor3 = edited(GOLDEN_PCAP, |b| put_u16(b, 6, 3));
        assert_eq!(open(&minor3).unwrap().packets.len(), 5);
        assert!(matches!(
            open_with(GOLDEN_PCAP, |l| l.file_bytes = 459),
            Err(PcapError::FileTooLarge {
                len: 460,
                limit: 459
            })
        ));

        // First section header faults.
        let bad_magic = edited(GOLDEN_PCAPNG, |b| put_u32(b, 8, 0x1234_5678));
        assert!(matches!(
            open(&bad_magic),
            Err(PcapError::BadSectionHeader(
                RecordError::BadByteOrderMagic {
                    offset: 0,
                    magic: 0x1234_5678
                }
            ))
        ));
        let version = edited(GOLDEN_PCAPNG, |b| put_u16(b, 12, 2));
        assert!(matches!(
            open(&version),
            Err(PcapError::UnsupportedVersion { major: 2, minor: 0 })
        ));
        let minor1 = edited(GOLDEN_PCAPNG, |b| put_u16(b, 14, 1));
        assert!(matches!(
            open(&minor1),
            Err(PcapError::UnsupportedVersion { major: 1, minor: 1 })
        ));
        let huge = edited(GOLDEN_PCAPNG, |b| put_u32(b, 4, 0xFFFF_FFF0));
        assert!(matches!(
            open(&huge),
            Err(PcapError::BadSectionHeader(
                RecordError::OversizeBlock { .. }
            ))
        ));
        let past_end = edited(GOLDEN_PCAPNG, |b| put_u32(b, 4, 2000));
        assert!(matches!(open(&past_end), Err(PcapError::HeaderTruncated)));
        let mismatch = edited(GOLDEN_PCAPNG, |b| put_u32(b, 4, 256));
        assert!(matches!(
            open(&mismatch),
            Err(PcapError::BadSectionHeader(
                RecordError::LengthMismatch { .. }
            ))
        ));
        // A 12-byte block puts its trailing length where the byte-order
        // magic belongs; a 16-byte one is too short for the fixed fields.
        let mut short = vec![0x0A, 0x0D, 0x0D, 0x0A];
        short.extend_from_slice(&12u32.to_le_bytes());
        short.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
        assert!(matches!(
            open(&short),
            Err(PcapError::BadSectionHeader(
                RecordError::LengthMismatch { .. }
            ))
        ));
        let mut short = vec![0x0A, 0x0D, 0x0D, 0x0A];
        short.extend_from_slice(&16u32.to_le_bytes());
        short.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
        short.extend_from_slice(&16u32.to_le_bytes());
        assert!(matches!(
            open(&short),
            Err(PcapError::BadSectionHeader(RecordError::BlockTooShort {
                len: 16,
                min: 28,
                ..
            }))
        ));
        // A later section's faults stop reading there instead.
        let later = edited(MULTI, |b| put_u32(b, 344 + 8, 0));
        let pcap = open(&later).unwrap();
        assert_eq!(pcap.packets.len(), 2);
        assert!(matches!(
            pcap.completeness,
            Completeness::Corrupt {
                error: RecordError::BadByteOrderMagic { offset: 344, .. }
            }
        ));
        // A header with only the section header reads as an empty capture.
        let pcap = open(&GOLDEN_PCAPNG[..72]).unwrap();
        assert!(pcap.packets.is_empty() && pcap.interfaces.is_empty() && pcap.is_complete());
    }

    #[test]
    fn packet_and_stream_budgets_drop_and_count() {
        let pcap = open_with(GOLDEN_PCAP, |l| l.packets = 2).unwrap();
        assert_eq!(pcap.packets.len(), 2);
        assert_eq!(pcap.statement.packet_records, 5);
        assert_eq!(
            pcap.statement.dropped.packet_limit,
            DropCount {
                packets: 3,
                bytes: 72 + 128 + 42,
            }
        );
        assert!(pcap.is_complete());

        // 100 bytes per stream: the 60-byte reply would take the handshake
        // stream to 114, and the IPv6 packet is 128 on its own.
        let pcap = open_with(GOLDEN_PCAP, |l| l.stream_bytes = 100).unwrap();
        let kept: Vec<_> = pcap.packets.iter().map(|p| p.offset).collect();
        assert_eq!(kept, [24, 170, 402]);
        assert_eq!(
            pcap.statement.dropped.stream_bytes,
            DropCount {
                packets: 2,
                bytes: 188,
            }
        );
        let per_stream: Vec<_> = pcap
            .streams
            .iter()
            .map(|s| (s.packets, s.bytes, s.dropped.packets, s.dropped.bytes))
            .collect();
        assert_eq!(per_stream, [(1, 54, 1, 60), (1, 72, 0, 0), (0, 0, 1, 128)]);

        // One stream tracked: packets of later streams are dropped; ARP,
        // which has no stream, is kept.
        let pcap = open_with(GOLDEN_PCAP, |l| l.streams = 1).unwrap();
        let kept: Vec<_> = pcap.packets.iter().map(|p| p.offset).collect();
        assert_eq!(kept, [24, 94, 402]);
        assert_eq!(
            pcap.statement.dropped.stream_table,
            DropCount {
                packets: 2,
                bytes: 200,
            }
        );
        assert_eq!(pcap.streams.len(), 1);

        // Structural budgets stop reading.
        let pcap = open_with(MULTI, |l| l.interfaces = 1).unwrap();
        assert!(pcap.packets.is_empty());
        assert_eq!(
            pcap.completeness,
            Completeness::Corrupt {
                error: RecordError::LimitExceeded {
                    offset: 80,
                    budget: LimitKind::Interfaces,
                    limit: 1,
                },
            }
        );
        let pcap = open_with(MULTI, |l| l.sections = 1).unwrap();
        assert_eq!(pcap.packets.len(), 2);
        assert_eq!(
            pcap.completeness,
            Completeness::Corrupt {
                error: RecordError::LimitExceeded {
                    offset: 344,
                    budget: LimitKind::Sections,
                    limit: 1,
                },
            }
        );
        let pcap = open_with(GOLDEN_PCAPNG, |l| l.string_bytes = 2).unwrap();
        assert_eq!(pcap.interfaces[0].name.as_deref(), Some("et"));
        assert_eq!(pcap.sections[0].user_application.as_deref(), Some("ma"));

        // T08 §4.14's budgets.
        assert_eq!(Limits::DEFAULT.file_bytes, 256 * 1024 * 1024);
        assert_eq!(Limits::DEFAULT.packets, 1_000_000);
        assert_eq!(Limits::DEFAULT.stream_bytes, 64 * 1024 * 1024);
    }

    /// A pcap file of `count` one-byte records whose original length 0 is
    /// under the captured length.
    fn short_originals(count: usize) -> Vec<u8> {
        let mut bytes = GOLDEN_PCAP[..FILE_HEADER_BYTES].to_vec();
        for index in 0..count {
            bytes.extend_from_slice(&(index as u32).to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&1u32.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.push(0xAB);
        }
        bytes
    }

    #[test]
    fn diagnostics_are_capped() {
        let bytes = short_originals(MAX_DIAGNOSTICS + 5);
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.packets.len(), MAX_DIAGNOSTICS + 5);
        assert_eq!(pcap.diagnostics.len(), MAX_DIAGNOSTICS + 1);
        assert_eq!(
            pcap.diagnostics.last(),
            Some(&Diagnostic::Suppressed { count: 5 })
        );
    }

    #[test]
    fn cancellation_is_checked() {
        let always = || true;
        assert!(matches!(
            Reader::open(GOLDEN_PCAP, Limits::DEFAULT, Cancellation::new(&always)),
            Err(PcapError::Cancelled(_))
        ));
        let bytes = short_originals(3 * CANCEL_STRIDE as usize);
        let calls = Cell::new(0);
        let second = || {
            calls.set(calls.get() + 1);
            calls.get() > 1
        };
        assert!(matches!(
            Reader::open(&bytes, Limits::DEFAULT, Cancellation::new(&second)),
            Err(PcapError::Cancelled(_))
        ));
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn streaming_reader_and_finish() {
        let mut reader = Reader::new(GOLDEN_PCAP, Limits::DEFAULT).unwrap();
        assert_eq!(reader.interfaces().len(), 1);
        let first = reader.next_packet(Cancellation::NEVER).unwrap().unwrap();
        assert_eq!(first.offset, 24);
        let partial = reader.finish();
        assert!(partial.packets.is_empty());
        assert_eq!(partial.statement.packets, 1);
        assert_eq!(partial.completeness, Completeness::Truncated { offset: 94 });

        let mut reader = Reader::new(GOLDEN_PCAPNG, Limits::DEFAULT).unwrap();
        let mut count = 0;
        while reader.next_packet(Cancellation::NEVER).unwrap().is_some() {
            count += 1;
        }
        assert!(reader.next_packet(Cancellation::NEVER).unwrap().is_none());
        assert_eq!(count, 5);
        assert!(reader.finish().is_complete());
    }

    #[test]
    fn writer_rejects_what_the_format_cannot_hold() {
        let options = FileOptions {
            link_type: LinkType::RAW,
            snap_len: 64,
            resolution: Resolution::Nanos,
            fcs_words: None,
        };
        let at = Timestamp { secs: 1, nanos: 2 };
        let new = |limits| Writer::new(Vec::new(), options, limits).unwrap();
        assert!(matches!(
            Writer::new(
                Vec::new(),
                FileOptions {
                    snap_len: 0,
                    ..options
                },
                Limits::DEFAULT
            ),
            Err(WriteError::ZeroSnapLen)
        ));
        let mut writer = new(Limits::DEFAULT);
        assert!(matches!(
            writer.packet(at, 65, &[0; 65]),
            Err(WriteError::OverSnapLen {
                len: 65,
                snap_len: 64
            })
        ));
        assert!(matches!(
            writer.packet(at, 3, &[0; 4]),
            Err(WriteError::OriginalShorterThanCaptured {
                captured: 4,
                original: 3
            })
        ));
        for bad in [
            Timestamp { secs: -1, nanos: 0 },
            Timestamp {
                secs: i64::from(u32::MAX) + 1,
                nanos: 0,
            },
            Timestamp {
                secs: 1,
                nanos: 1_000_000_000,
            },
        ] {
            assert!(matches!(
                writer.packet(bad, 1, &[0]),
                Err(WriteError::TimestampOutOfRange { .. })
            ));
        }
        let mut small = Limits::DEFAULT;
        small.packet_bytes = 8;
        assert!(matches!(
            new(small).packet(at, 9, &[0; 9]),
            Err(WriteError::OversizePacket { len: 9, limit: 8 })
        ));
        small = Limits::DEFAULT;
        small.packets = 1;
        let mut writer = new(small);
        writer.packet(at, 1, &[0]).unwrap();
        assert!(matches!(
            writer.packet(at, 1, &[0]),
            Err(WriteError::PacketLimit { limit: 1 })
        ));
        small = Limits::DEFAULT;
        small.file_bytes = (FILE_HEADER_BYTES + RECORD_HEADER_BYTES + 4) as u64;
        let mut writer = new(small);
        writer.packet(at, 4, &[1, 2, 3, 4]).unwrap();
        assert!(matches!(
            writer.packet(at, 1, &[0]),
            Err(WriteError::FileLimit { .. })
        ));
        small.file_bytes = 10;
        assert!(matches!(
            Writer::new(Vec::new(), options, small),
            Err(WriteError::FileLimit { limit: 10 })
        ));

        // Rewriting needs a timestamp per packet and an interface.
        let mut pcap = open(GOLDEN_PCAPNG).unwrap();
        pcap.packets[0].timestamp = None;
        assert!(matches!(
            rewrite(&pcap, Resolution::Micros),
            Err(WriteError::MissingTimestamp { offset: 128 })
        ));
        let empty = open(&GOLDEN_PCAPNG[..72]).unwrap();
        assert!(matches!(
            rewrite(&empty, Resolution::Micros),
            Err(WriteError::NoInterface)
        ));

        // What the writer accepts reads back exactly.
        let mut writer = Writer::new(
            Vec::new(),
            FileOptions {
                fcs_words: Some(2),
                ..options
            },
            Limits::DEFAULT,
        )
        .unwrap();
        let v4 = [
            0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 7, 0, 9,
        ];
        writer.packet(at, 100, &v4).unwrap();
        writer
            .packet(
                Timestamp {
                    secs: 9,
                    nanos: 999_999_999,
                },
                1,
                &[0x60],
            )
            .unwrap();
        let bytes = writer.finish().unwrap();
        let pcap = open(&bytes).unwrap();
        assert_eq!(pcap.interfaces[0].fcs, Some(Fcs::Words16(2)));
        assert_eq!(pcap.interfaces[0].link_type, LinkType::RAW);
        let packets: Vec<_> = pcap
            .packets
            .iter()
            .map(|p| (p.timestamp, p.original_len, p.data.to_vec()))
            .collect();
        assert_eq!(
            packets,
            [
                (Some(at), 100, v4.to_vec()),
                (ts(9, 999_999_999), 1, vec![0x60]),
            ]
        );
        assert_eq!(
            pcap.streams[0].key.low,
            Endpoint {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                port: 7,
            }
        );
        assert_eq!(pcap.streams[0].key.transport, Transport::Udp);
    }

    #[test]
    fn reports_serialize_lengths_not_bytes() {
        let pcap = open(GOLDEN_PCAPNG).unwrap();
        let json = serde_json::to_value(&pcap).unwrap();
        assert_eq!(json["format"]["kind"], "pcapng");
        assert_eq!(json["packets"][0]["captured_len"], 54);
        assert_eq!(json["packets"][3]["original_len"], 177);
        assert_eq!(json["interfaces"][0]["link_type"], 1);
        assert_eq!(json["interfaces"][0]["resolution"]["base"], "decimal");
        assert_eq!(json["secrets"][0]["len"], 176);
        assert_eq!(json["completeness"]["status"], "complete");
        assert_eq!(json["streams"][1]["key"]["transport"], "udp");
        assert_eq!(json["streams"][1]["key"]["low"]["addr"], "10.0.2.3");
        let multi = serde_json::to_value(open(MULTI).unwrap()).unwrap();
        assert_eq!(multi["diagnostics"][0]["kind"], "unknown_interface");
        assert_eq!(multi["packets"][2]["timestamp"], serde_json::Value::Null);
    }

    fn check_invariants(input: &[u8], pcap: &Pcap<'_>) {
        let range = input.as_ptr_range();
        let inside = |data: &[u8]| {
            data.is_empty()
                || (range.start <= data.as_ptr() && data.as_ptr_range().end <= range.end)
        };
        assert_eq!(pcap.packets.len() as u64, pcap.statement.packets);
        assert!(pcap.statement.packets <= pcap.statement.packet_records);
        assert!(pcap.diagnostics.len() <= MAX_DIAGNOSTICS + 1);
        for packet in &pcap.packets {
            assert!(inside(packet.data));
            assert!((packet.interface as usize) < pcap.interfaces.len());
            assert!(
                packet
                    .stream
                    .is_none_or(|s| (s as usize) < pcap.streams.len())
            );
            assert!(packet.data.len() <= Limits::DEFAULT.packet_bytes as usize);
            assert!(packet.timestamp.is_none_or(|t| t.nanos < 1_000_000_000));
        }
        for secrets in &pcap.secrets {
            assert!(inside(secrets.data));
        }
        for interface in &pcap.interfaces {
            for text in [&interface.name, &interface.description] {
                assert!(text.iter().all(|t| !t.chars().any(char::is_control)));
            }
        }
    }

    #[test]
    fn byte_mutations_never_panic() {
        let seeds = [GOLDEN_PCAP, GOLDEN_PCAPNG, MULTI, NANOS_BE];
        let (mut accepted, mut rejected, mut rewritten) = (0, 0, 0);
        for (seed_index, seed) in seeds.iter().enumerate() {
            for (case, bytes) in
                mutations::byte_mutations(seed, 5000, 0x9CA9_5EED + seed_index as u64).enumerate()
            {
                let pcap = match open(&bytes) {
                    Ok(pcap) => pcap,
                    Err(error) => {
                        rejected += 1;
                        assert!(
                            !error.to_string().is_empty(),
                            "seed {seed_index} case {case}"
                        );
                        continue;
                    }
                };
                accepted += 1;
                check_invariants(&bytes, &pcap);
                for diagnostic in &pcap.diagnostics {
                    assert!(!diagnostic.to_string().is_empty());
                }
                // Whatever the writer accepts reads back to the same packets.
                let Ok(written) = rewrite(&pcap, Resolution::Nanos) else {
                    continue;
                };
                rewritten += 1;
                let back = open(&written)
                    .unwrap_or_else(|error| panic!("seed {seed_index} case {case}: {error}"));
                assert!(back.is_complete(), "seed {seed_index} case {case}");
                assert_eq!(back.packets.len(), pcap.packets.len());
                for (a, b) in back.packets.iter().zip(&pcap.packets) {
                    assert_eq!(
                        (a.timestamp, a.original_len, a.data),
                        (b.timestamp, b.original_len, b.data),
                        "seed {seed_index} case {case}"
                    );
                }
            }
        }
        assert!(
            accepted > 0 && rejected > 0 && rewritten > 0,
            "{accepted} accepted, {rejected} rejected, {rewritten} rewritten"
        );
    }
}
