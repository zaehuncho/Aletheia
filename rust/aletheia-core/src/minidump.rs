//! Bounded minidump (`MDMP`) reader (T08 §4.9, §4.12).
//!
//! [`read`] checks the `MDMP` header and decodes eight streams: the thread
//! list (3), module list (4), memory list (5), exception (6), system info
//! (7), Memory64 list (9), memory info list (16) and thread info list (17).
//! Other streams are listed in [`MemoryImage::streams`] and not decoded.
//!
//! The result, [`MemoryImage`], borrows the input. Captured memory, thread
//! stacks and contexts, and CodeView and misc records are [`Span`]s into it,
//! so a multi-gigabyte full-memory dump is never copied. Modules keep their
//! CodeView GUID and age for PDB lookup.
//!
//! Every byte is hostile. Budgets come from the caller's [`Limits`], never
//! from the file, and every count is checked against its limit and then
//! against the bytes its stream holds before anything is allocated. The rules
//! are:
//!
//! - Structure the reader needs to find data is checked, and a violation is
//!   an error with no partial image: the header, the directory, list counts
//!   and entry sizes, and every location descriptor (each must lie inside the
//!   file, including descriptors of streams the reader does not decode).
//! - Address ranges must not wrap: `start + size` must fit in a `u64`, so a
//!   range whose last byte is at `u64::MAX` is rejected as well. Captured
//!   memory ranges must not overlap, and neither may memory info ranges or
//!   nonempty module ranges.
//!   The one exception is a range that the memory list and the Memory64 list
//!   each hold once with equal bytes, which is kept once with a diagnostic;
//!   a range either list holds twice is an overlap.
//! - Detail that only labels data is kept as raw spans with a [`Diagnostic`]:
//!   a context the reader cannot decode, an unknown or short CodeView record,
//!   an empty memory range, a duplicate thread id.
//! - Strings (module names, the service-pack text, CodeView PDB names) are
//!   labels, never paths to open. Each is capped at
//!   [`Limits::string_bytes`], all of them together at
//!   [`Limits::text_bytes`] (several modules may point at one string, so each
//!   read is charged, by its encoded size before decoding and by its decoded
//!   size when that is larger), and control characters are escaped.
//!
//! Layouts are Microsoft's public `minidumpapiset.h` structures, packed to 4
//! bytes, and the x86 and x64 `CONTEXT` records from `winnt.h`. Converting an
//! image to `recovered::Manifest` mappings or T13's `MemoryMap`, and the
//! read-only `DumpTarget`, are T08-M7.

use crate::cancellation::{Cancellation, Cancelled};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt;
use std::ops::Range;

/// The first four bytes of every minidump.
pub const SIGNATURE: &[u8; 4] = b"MDMP";
/// `MINIDUMP_VERSION`, the low 16 bits of the header's version field.
pub const VERSION: u16 = 0xA793;
/// Diagnostics kept per image; later ones are counted in `Suppressed`.
pub const MAX_DIAGNOSTICS: usize = 1000;

/// `MEMORY_BASIC_INFORMATION.State` values.
pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_FREE: u32 = 0x1_0000;
/// `MEMORY_BASIC_INFORMATION.Type` values.
pub const MEM_PRIVATE: u32 = 0x2_0000;
pub const MEM_MAPPED: u32 = 0x4_0000;
pub const MEM_IMAGE: u32 = 0x100_0000;
/// The architecture bit of an x64 or x86 `CONTEXT.ContextFlags`.
pub const CONTEXT_AMD64: u32 = 0x0010_0000;
pub const CONTEXT_I386: u32 = 0x0001_0000;

const MIB: usize = 1024 * 1024;
const HEADER_BYTES: usize = 32;
const DIRECTORY_ENTRY_BYTES: usize = 12;
const UNUSED_STREAM: u32 = 0;
const THREAD_BYTES: usize = 48;
const MODULE_BYTES: usize = 108;
const MEMORY_DESCRIPTOR_BYTES: usize = 16;
const MEMORY64_HEADER_BYTES: usize = 16;
const MEMORY64_DESCRIPTOR_BYTES: usize = 16;
const EXCEPTION_STREAM_BYTES: usize = 168;
const EXCEPTION_PARAMETERS: u32 = 15;
const SYSTEM_INFO_BYTES: usize = 56;
const MEMORY_INFO_HEADER_BYTES: u32 = 16;
const MEMORY_INFO_BYTES: u32 = 48;
const THREAD_INFO_HEADER_BYTES: u32 = 12;
const THREAD_INFO_BYTES: u32 = 64;
const X64_CONTEXT_BYTES: usize = 0x4D0;
const X86_CONTEXT_BYTES: usize = 0x2CC;
const FIXED_FILE_INFO_SIGNATURE: u32 = 0xFEEF_04BD;
const RSDS_HEADER_BYTES: usize = 24;
const NB10_HEADER_BYTES: usize = 16;
/// Loops check for cancellation once per this many items.
const CANCEL_STRIDE: usize = 1024;

/// Reader budgets. T08 §4.9 fixes modules, threads and regions; the rest are
/// chosen here and documented per field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// Directory entries. Not in §4.9; writers emit a few dozen at most.
    pub streams: usize,
    pub modules: usize,
    /// Thread list entries, and separately thread info list entries.
    pub threads: usize,
    /// Captured memory ranges, the memory list and Memory64 list together.
    pub regions: usize,
    /// Memory info list entries. Not in §4.9; chosen equal to `regions`.
    pub memory_info: usize,
    /// One string in the bytes of its encoding. Not in §4.9; chosen to hold
    /// a 32,767-character path.
    pub string_bytes: usize,
    /// All strings together. Not in §4.9. Each string is charged the larger
    /// of its encoded size and its decoded UTF-8 size, and the encoded size
    /// before it is decoded, so a string that decodes to nothing still counts
    /// each time a structure points at it.
    pub text_bytes: usize,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        streams: 1024,
        modules: 4096,
        threads: 4096,
        regions: 65_536,
        memory_info: 65_536,
        string_bytes: 64 * 1024,
        text_bytes: 16 * MIB,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which budget a [`MinidumpError::LimitExceeded`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    Streams,
    Modules,
    Threads,
    ThreadInfo,
    Regions,
    MemoryInfo,
    StringBytes,
    TextBytes,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Streams => "stream",
            Self::Modules => "module",
            Self::Threads => "thread",
            Self::ThreadInfo => "thread info",
            Self::Regions => "memory range",
            Self::MemoryInfo => "memory info",
            Self::StringBytes => "string byte",
            Self::TextBytes => "total text byte",
        })
    }
}

/// The streams this reader decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    ThreadList,
    ModuleList,
    MemoryList,
    Exception,
    SystemInfo,
    Memory64List,
    MemoryInfoList,
    ThreadInfoList,
}

impl StreamKind {
    pub const ALL: [Self; 8] = [
        Self::ThreadList,
        Self::ModuleList,
        Self::MemoryList,
        Self::Exception,
        Self::SystemInfo,
        Self::Memory64List,
        Self::MemoryInfoList,
        Self::ThreadInfoList,
    ];

    /// The `MINIDUMP_STREAM_TYPE` value.
    pub const fn stream_type(self) -> u32 {
        match self {
            Self::ThreadList => 3,
            Self::ModuleList => 4,
            Self::MemoryList => 5,
            Self::Exception => 6,
            Self::SystemInfo => 7,
            Self::Memory64List => 9,
            Self::MemoryInfoList => 16,
            Self::ThreadInfoList => 17,
        }
    }

    pub fn from_type(stream_type: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.stream_type() == stream_type)
    }

    const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for StreamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ThreadList => "thread list",
            Self::ModuleList => "module list",
            Self::MemoryList => "memory list",
            Self::Exception => "exception",
            Self::SystemInfo => "system info",
            Self::Memory64List => "Memory64 list",
            Self::MemoryInfoList => "memory info list",
            Self::ThreadInfoList => "thread info list",
        })
    }
}

/// The structure an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Structure {
    Directory,
    Stream { stream_type: u32 },
    ModuleName,
    CsdVersion,
    CodeView,
    MiscRecord,
    Module,
    ThreadStack,
    ThreadContext,
    ExceptionContext,
    Memory,
    Memory64Data,
    MemoryInfo,
}

impl fmt::Display for Structure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory => f.write_str("stream directory"),
            Self::Stream { stream_type } => match StreamKind::from_type(*stream_type) {
                Some(kind) => write!(f, "{kind} stream"),
                None => write!(f, "stream of type {stream_type}"),
            },
            Self::ModuleName => f.write_str("module name"),
            Self::CsdVersion => f.write_str("service-pack string"),
            Self::CodeView => f.write_str("CodeView record"),
            Self::MiscRecord => f.write_str("misc record"),
            Self::Module => f.write_str("module"),
            Self::ThreadStack => f.write_str("thread stack"),
            Self::ThreadContext => f.write_str("thread context"),
            Self::ExceptionContext => f.write_str("exception context"),
            Self::Memory => f.write_str("memory range"),
            Self::Memory64Data => f.write_str("Memory64 range data"),
            Self::MemoryInfo => f.write_str("memory info range"),
        }
    }
}

/// A virtual address range, `start..end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VaRange {
    #[serde(serialize_with = "hex::u64")]
    pub start: u64,
    #[serde(serialize_with = "hex::u64")]
    pub end: u64,
}

impl fmt::Display for VaRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}..{:#x}", self.start, self.end)
    }
}

/// Failures that leave no usable image.
#[derive(Debug, thiserror::Error)]
pub enum MinidumpError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("not a minidump: the file does not start with MDMP")]
    BadSignature,
    #[error("minidump is {len} bytes, shorter than its 32-byte header")]
    HeaderTruncated { len: usize },
    #[error("unsupported minidump version {version:#06x}")]
    UnsupportedVersion { version: u16 },
    #[error("{what}: {size} bytes at file offset {offset:#x} lie outside the {file_len}-byte file")]
    OutOfBounds {
        what: Structure,
        offset: u64,
        size: u64,
        file_len: u64,
    },
    #[error("{kind} count {count} is over the limit of {limit}")]
    LimitExceeded {
        kind: LimitKind,
        count: u64,
        limit: u64,
    },
    #[error("the {stream} stream appears more than once")]
    DuplicateStream { stream: StreamKind },
    #[error("the {stream} stream is {actual} bytes, but {count} entries need {expected}")]
    StreamSize {
        stream: StreamKind,
        count: u64,
        expected: u64,
        actual: u64,
    },
    #[error(
        "the {stream} stream declares {header}-byte headers and {entry}-byte entries, below {min_header} and {min_entry}"
    )]
    EntrySize {
        stream: StreamKind,
        header: u32,
        entry: u32,
        min_header: u32,
        min_entry: u32,
    },
    #[error("{what} at {start:#x} with size {size:#x} wraps past the end of the address space")]
    AddressOverflow {
        what: Structure,
        start: u64,
        size: u64,
    },
    #[error("{what}s {first} and {second} overlap")]
    Overlap {
        what: Structure,
        first: VaRange,
        second: VaRange,
    },
    #[error("{what} at file offset {offset:#x} has an odd UTF-16 byte length {len}")]
    OddStringLength {
        what: Structure,
        offset: u64,
        len: u32,
    },
    #[error("the exception record declares {count} parameters; it holds at most 15")]
    ExceptionParameters { count: u32 },
}

/// A byte range of the input file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Span {
    pub offset: usize,
    pub len: usize,
}

impl Span {
    pub fn range(self) -> Range<usize> {
        self.offset..self.offset.saturating_add(self.len)
    }

    pub fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// `MINIDUMP_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Header {
    pub version: u16,
    /// The implementation-specific high 16 bits of the version field.
    pub implementation_version: u16,
    pub stream_count: u32,
    pub directory_offset: u32,
    pub checksum: u32,
    pub timestamp: u32,
    #[serde(serialize_with = "hex::u64")]
    pub flags: u64,
}

/// One directory entry. `UnusedStream` (type 0) entries are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StreamEntry {
    /// Position in the directory.
    pub index: u32,
    pub stream_type: u32,
    /// Set for the streams this reader decodes.
    pub kind: Option<StreamKind>,
    pub span: Span,
}

/// `MINIDUMP_SYSTEM_INFO.ProcessorArchitecture`, named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86,
    X64,
    Arm,
    Arm64,
    Ia64,
    Unknown,
}

impl Architecture {
    pub fn from_raw(value: u16) -> Self {
        match value {
            0 => Self::X86,
            5 => Self::Arm,
            6 => Self::Ia64,
            9 => Self::X64,
            12 => Self::Arm64,
            _ => Self::Unknown,
        }
    }
}

/// `MINIDUMP_SYSTEM_INFO`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemInfo {
    pub architecture: Architecture,
    pub processor_architecture: u16,
    pub processor_level: u16,
    pub processor_revision: u16,
    pub processors: u8,
    pub product_type: u8,
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    pub platform_id: u32,
    /// `None` when `CSDVersionRva` is 0.
    pub csd_version: Option<String>,
    pub suite_mask: u16,
    /// `CPU_INFORMATION` as six little-endian words; on x86 and x64 the
    /// first three are the CPUID vendor string.
    pub cpu: [u32; 6],
}

/// `VS_FIXEDFILEINFO`, kept only when its signature is `0xFEEF04BD`.
/// Versions are `(MS << 32) | LS`; they and the date are written to JSON as
/// hex strings, like addresses, because they pass 2^53.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FixedFileInfo {
    pub struct_version: u32,
    #[serde(serialize_with = "hex::u64")]
    pub file_version: u64,
    #[serde(serialize_with = "hex::u64")]
    pub product_version: u64,
    pub flags_mask: u32,
    pub flags: u32,
    pub os: u32,
    pub file_type: u32,
    pub file_subtype: u32,
    #[serde(serialize_with = "hex::u64")]
    pub date: u64,
}

/// A module's CodeView record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum CodeView {
    /// `RSDS`. `guid` is formatted as `pe::codeview` formats it.
    Pdb70 {
        guid: String,
        age: u32,
        pdb_name: String,
        span: Span,
    },
    /// `NB10`.
    Pdb20 {
        signature: u32,
        age: u32,
        pdb_name: String,
        span: Span,
    },
    /// Any other signature, or an `RSDS` or `NB10` record too short for its
    /// own header. A record of fewer than four bytes has no signature: the
    /// module gets no CodeView and a `CodeViewTruncated` diagnostic.
    Other { signature: u32, span: Span },
}

/// `MINIDUMP_MODULE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Module {
    #[serde(serialize_with = "hex::u64")]
    pub base: u64,
    pub size: u32,
    pub checksum: u32,
    pub timestamp: u32,
    /// Empty when `ModuleNameRva` is 0.
    pub name: String,
    pub version: Option<FixedFileInfo>,
    pub codeview: Option<CodeView>,
    pub misc_record: Option<Span>,
}

impl Module {
    pub fn range(&self) -> VaRange {
        VaRange {
            start: self.base,
            end: self.base.saturating_add(u64::from(self.size)),
        }
    }

    pub fn contains(&self, va: u64) -> bool {
        va >= self.base && va - self.base < u64::from(self.size)
    }
}

/// `MINIDUMP_MEMORY_DESCRIPTOR`: the start address and the bytes captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MemoryDescriptor {
    #[serde(serialize_with = "hex::u64")]
    pub start: u64,
    pub span: Span,
}

/// A thread or exception context. `registers` is `None` when the reader
/// could not decode it (a diagnostic says why); the bytes stay in `span`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Context {
    pub span: Span,
    pub registers: Option<Registers>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "arch", rename_all = "snake_case")]
pub enum Registers {
    X64(X64Registers),
    X86(X86Registers),
}

/// The x64 `CONTEXT` fields up to `Rip`. `context_flags` says which groups
/// the writer filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct X64Registers {
    pub context_flags: u32,
    pub mxcsr: u32,
    pub cs: u16,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
    pub ss: u16,
    pub eflags: u32,
    #[serde(serialize_with = "hex::u64")]
    pub dr0: u64,
    #[serde(serialize_with = "hex::u64")]
    pub dr1: u64,
    #[serde(serialize_with = "hex::u64")]
    pub dr2: u64,
    #[serde(serialize_with = "hex::u64")]
    pub dr3: u64,
    #[serde(serialize_with = "hex::u64")]
    pub dr6: u64,
    #[serde(serialize_with = "hex::u64")]
    pub dr7: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rax: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rcx: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rdx: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rbx: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rsp: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rbp: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rsi: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rdi: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r8: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r9: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r10: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r11: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r12: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r13: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r14: u64,
    #[serde(serialize_with = "hex::u64")]
    pub r15: u64,
    #[serde(serialize_with = "hex::u64")]
    pub rip: u64,
}

impl X64Registers {
    fn parse(c: &[u8; X64_CONTEXT_BYTES]) -> Self {
        let q = |at| u64_le(c, at);
        Self {
            context_flags: u32_le(c, 0x30),
            mxcsr: u32_le(c, 0x34),
            cs: u16_le(c, 0x38),
            ds: u16_le(c, 0x3A),
            es: u16_le(c, 0x3C),
            fs: u16_le(c, 0x3E),
            gs: u16_le(c, 0x40),
            ss: u16_le(c, 0x42),
            eflags: u32_le(c, 0x44),
            dr0: q(0x48),
            dr1: q(0x50),
            dr2: q(0x58),
            dr3: q(0x60),
            dr6: q(0x68),
            dr7: q(0x70),
            rax: q(0x78),
            rcx: q(0x80),
            rdx: q(0x88),
            rbx: q(0x90),
            rsp: q(0x98),
            rbp: q(0xA0),
            rsi: q(0xA8),
            rdi: q(0xB0),
            r8: q(0xB8),
            r9: q(0xC0),
            r10: q(0xC8),
            r11: q(0xD0),
            r12: q(0xD8),
            r13: q(0xE0),
            r14: q(0xE8),
            r15: q(0xF0),
            rip: q(0xF8),
        }
    }

    /// A general-purpose register by its x86 encoding number: 0 `rax`,
    /// 1 `rcx`, 2 `rdx`, 3 `rbx`, 4 `rsp`, 5 `rbp`, 6 `rsi`, 7 `rdi`, then
    /// `r8` to `r15`.
    pub fn gpr(&self, number: u8) -> Option<u64> {
        Some(match number {
            0 => self.rax,
            1 => self.rcx,
            2 => self.rdx,
            3 => self.rbx,
            4 => self.rsp,
            5 => self.rbp,
            6 => self.rsi,
            7 => self.rdi,
            8 => self.r8,
            9 => self.r9,
            10 => self.r10,
            11 => self.r11,
            12 => self.r12,
            13 => self.r13,
            14 => self.r14,
            15 => self.r15,
            _ => return None,
        })
    }
}

/// The x86 `CONTEXT` integer, control, segment and debug registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct X86Registers {
    pub context_flags: u32,
    pub dr0: u32,
    pub dr1: u32,
    pub dr2: u32,
    pub dr3: u32,
    pub dr6: u32,
    pub dr7: u32,
    pub gs: u32,
    pub fs: u32,
    pub es: u32,
    pub ds: u32,
    pub edi: u32,
    pub esi: u32,
    pub ebx: u32,
    pub edx: u32,
    pub ecx: u32,
    pub eax: u32,
    pub ebp: u32,
    pub eip: u32,
    pub cs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub ss: u32,
}

impl X86Registers {
    fn parse(c: &[u8; X86_CONTEXT_BYTES]) -> Self {
        let d = |at| u32_le(c, at);
        Self {
            context_flags: d(0x00),
            dr0: d(0x04),
            dr1: d(0x08),
            dr2: d(0x0C),
            dr3: d(0x10),
            dr6: d(0x14),
            dr7: d(0x18),
            gs: d(0x8C),
            fs: d(0x90),
            es: d(0x94),
            ds: d(0x98),
            edi: d(0x9C),
            esi: d(0xA0),
            ebx: d(0xA4),
            edx: d(0xA8),
            ecx: d(0xAC),
            eax: d(0xB0),
            ebp: d(0xB4),
            eip: d(0xB8),
            cs: d(0xBC),
            eflags: d(0xC0),
            esp: d(0xC4),
            ss: d(0xC8),
        }
    }
}

/// `MINIDUMP_THREAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Thread {
    pub id: u32,
    pub suspend_count: u32,
    pub priority_class: u32,
    pub priority: u32,
    #[serde(serialize_with = "hex::u64")]
    pub teb: u64,
    pub stack: MemoryDescriptor,
    /// `None` when the context descriptor is empty.
    pub context: Option<Context>,
}

/// `MINIDUMP_THREAD_INFO`. The `FILETIME` fields are written to JSON as hex
/// strings, like addresses, because they pass 2^53.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ThreadInfo {
    pub thread_id: u32,
    pub dump_flags: u32,
    pub dump_error: u32,
    pub exit_status: u32,
    #[serde(serialize_with = "hex::u64")]
    pub create_time: u64,
    #[serde(serialize_with = "hex::u64")]
    pub exit_time: u64,
    #[serde(serialize_with = "hex::u64")]
    pub kernel_time: u64,
    #[serde(serialize_with = "hex::u64")]
    pub user_time: u64,
    #[serde(serialize_with = "hex::u64")]
    pub start_address: u64,
    #[serde(serialize_with = "hex::u64")]
    pub affinity: u64,
}

/// `MINIDUMP_EXCEPTION_STREAM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Exception {
    pub thread_id: u32,
    pub code: u32,
    pub flags: u32,
    /// `ExceptionRecord`, the address of a chained record in the process.
    #[serde(serialize_with = "hex::u64")]
    pub record: u64,
    #[serde(serialize_with = "hex::u64")]
    pub address: u64,
    /// The first `NumberParameters` entries of `ExceptionInformation`.
    #[serde(serialize_with = "hex::u64_slice")]
    pub parameters: Vec<u64>,
    pub context: Option<Context>,
}

/// Which list a captured range came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionSource {
    Memory64List,
    MemoryList,
}

/// A captured memory range: `span.len` bytes at virtual address `start`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Region {
    #[serde(serialize_with = "hex::u64")]
    pub start: u64,
    pub span: Span,
    pub source: RegionSource,
    /// Position in its list.
    pub index: u32,
}

impl Region {
    pub fn len(&self) -> u64 {
        self.span.len as u64
    }

    pub fn is_empty(&self) -> bool {
        self.span.len == 0
    }

    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.len())
    }

    pub fn range(&self) -> VaRange {
        VaRange {
            start: self.start,
            end: self.end(),
        }
    }

    pub fn contains(&self, va: u64) -> bool {
        va >= self.start && va - self.start < self.len()
    }
}

/// `MINIDUMP_MEMORY_INFO`, one `VirtualQuery` region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MemoryInfo {
    #[serde(serialize_with = "hex::u64")]
    pub base: u64,
    #[serde(serialize_with = "hex::u64")]
    pub allocation_base: u64,
    pub allocation_protect: u32,
    #[serde(serialize_with = "hex::u64")]
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    /// `Type`: `MEM_PRIVATE`, `MEM_MAPPED` or `MEM_IMAGE`.
    pub kind: u32,
}

/// Access rights decoded from a `PAGE_*` protection value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub guard: bool,
}

impl Permissions {
    /// `None` for a value whose low byte is not exactly one `PAGE_*` right.
    pub fn from_protect(protect: u32) -> Option<Self> {
        let (read, write, execute) = match protect & 0xFF {
            0x01 => (false, false, false),
            0x02 => (true, false, false),
            0x04 | 0x08 => (true, true, false),
            0x10 => (false, false, true),
            0x20 => (true, false, true),
            0x40 | 0x80 => (true, true, true),
            _ => return None,
        };
        Some(Self {
            read,
            write,
            execute,
            guard: protect & 0x100 != 0,
        })
    }
}

impl MemoryInfo {
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    pub fn range(&self) -> VaRange {
        VaRange {
            start: self.base,
            end: self.end(),
        }
    }

    pub fn contains(&self, va: u64) -> bool {
        va >= self.base && va - self.base < self.size
    }

    pub fn is_committed(&self) -> bool {
        self.state == MEM_COMMIT
    }

    /// The current protection's rights; `None` for an uncommitted region or
    /// an unrecognized value.
    pub fn permissions(&self) -> Option<Permissions> {
        self.is_committed()
            .then(|| Permissions::from_protect(self.protect))
            .flatten()
    }
}

/// Why a context was kept undecoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextIssue {
    /// No system info stream names the architecture.
    NoSystemInfo,
    /// Only x86 and x64 contexts are decoded.
    UnsupportedArchitecture,
    /// Shorter than that architecture's `CONTEXT`.
    TooSmall,
}

/// Something the reader noticed without failing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    /// A memory descriptor with no bytes; it is not kept as a region.
    EmptyRegion {
        source: RegionSource,
        index: u32,
        #[serde(serialize_with = "hex::u64")]
        start: u64,
    },
    /// A memory list range equal in place and bytes to a Memory64 range; the
    /// Memory64 one is kept. Each kept range absorbs at most one duplicate.
    DuplicateRegion {
        #[serde(serialize_with = "hex::u64")]
        start: u64,
        len: u64,
    },
    /// A memory info entry with size 0; it is not kept.
    EmptyMemoryInfo {
        index: u64,
        #[serde(serialize_with = "hex::u64")]
        base: u64,
    },
    DuplicateThreadId {
        thread_id: u32,
    },
    /// The exception names a thread the thread list does not hold.
    ExceptionThreadNotListed {
        thread_id: u32,
    },
    ContextUndecoded {
        thread_id: u32,
        /// The exception stream's context rather than the thread list's.
        exception: bool,
        len: usize,
        reason: ContextIssue,
    },
    CodeViewUnrecognized {
        module: u32,
        signature: u32,
    },
    CodeViewTruncated {
        module: u32,
        len: usize,
    },
    Suppressed {
        count: u64,
    },
}

/// A decoded minidump that borrows the input.
///
/// Regions are sorted by start address and disjoint, as are memory info
/// entries; modules and threads keep the dump's order.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryImage<'a> {
    #[serde(skip)]
    data: &'a [u8],
    header: Header,
    streams: Vec<StreamEntry>,
    system: Option<SystemInfo>,
    modules: Vec<Module>,
    threads: Vec<Thread>,
    thread_info: Vec<ThreadInfo>,
    exception: Option<Exception>,
    regions: Vec<Region>,
    memory_info: Vec<MemoryInfo>,
    diagnostics: Vec<Diagnostic>,
    /// Indices of nonempty modules, sorted by base.
    #[serde(skip)]
    module_order: Vec<u32>,
}

impl<'a> MemoryImage<'a> {
    /// The whole input.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn streams(&self) -> &[StreamEntry] {
        &self.streams
    }

    pub fn system(&self) -> Option<&SystemInfo> {
        self.system.as_ref()
    }

    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    pub fn threads(&self) -> &[Thread] {
        &self.threads
    }

    pub fn thread_info(&self) -> &[ThreadInfo] {
        &self.thread_info
    }

    pub fn exception(&self) -> Option<&Exception> {
        self.exception.as_ref()
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn memory_info(&self) -> &[MemoryInfo] {
        &self.memory_info
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// The input bytes of a span this image returned.
    pub fn span_bytes(&self, span: Span) -> &'a [u8] {
        self.data.get(span.range()).unwrap_or_default()
    }

    pub fn region_bytes(&self, region: &Region) -> &'a [u8] {
        self.span_bytes(region.span)
    }

    pub fn context_bytes(&self, context: &Context) -> &'a [u8] {
        self.span_bytes(context.span)
    }

    fn region_index(&self, va: u64) -> Option<usize> {
        let index = self
            .regions
            .partition_point(|region| region.start <= va)
            .checked_sub(1)?;
        self.regions[index].contains(va).then_some(index)
    }

    pub fn region_at(&self, va: u64) -> Option<&Region> {
        self.region_index(va).map(|index| &self.regions[index])
    }

    /// `len` captured bytes at `va` when one region holds all of them.
    pub fn read(&self, va: u64, len: usize) -> Option<&'a [u8]> {
        let region = self.region_at(va)?;
        let offset = usize::try_from(va - region.start).ok()?;
        self.region_bytes(region)
            .get(offset..offset.checked_add(len)?)
    }

    /// Copy captured bytes from `va` into `out`, across regions that touch,
    /// and return how many were copied. It stops at the first byte that was
    /// not captured.
    pub fn read_into(&self, va: u64, out: &mut [u8]) -> usize {
        let Some(mut index) = self.region_index(va) else {
            return 0;
        };
        let mut at = va;
        let mut copied = 0;
        while copied < out.len() {
            let Some(region) = self.regions.get(index) else {
                break;
            };
            if !region.contains(at) {
                break;
            }
            let offset = (at - region.start) as usize;
            let available = self.region_bytes(region).get(offset..).unwrap_or_default();
            let count = available.len().min(out.len() - copied);
            out[copied..copied + count].copy_from_slice(&available[..count]);
            copied += count;
            at = region.end();
            index += 1;
        }
        copied
    }

    pub fn module_at(&self, va: u64) -> Option<&Module> {
        let index = self
            .module_order
            .partition_point(|&index| self.modules[index as usize].base <= va)
            .checked_sub(1)?;
        let module = &self.modules[self.module_order[index] as usize];
        module.contains(va).then_some(module)
    }

    pub fn memory_info_at(&self, va: u64) -> Option<&MemoryInfo> {
        let index = self
            .memory_info
            .partition_point(|info| info.base <= va)
            .checked_sub(1)?;
        let info = &self.memory_info[index];
        info.contains(va).then_some(info)
    }

    /// The first thread with this id.
    pub fn thread(&self, id: u32) -> Option<&Thread> {
        self.threads.iter().find(|thread| thread.id == id)
    }
}

/// Whether `bytes` starts with the minidump signature.
pub fn is_minidump(bytes: &[u8]) -> bool {
    bytes.starts_with(SIGNATURE)
}

/// Decode a minidump. See the module documentation for what is an error and
/// what is a diagnostic.
pub fn read<'a>(
    bytes: &'a [u8],
    limits: Limits,
    cancel: Cancellation<'_>,
) -> Result<MemoryImage<'a>, MinidumpError> {
    cancel.check()?;
    let header = parse_header(bytes)?;
    let mut parser = Parser {
        data: bytes,
        limits,
        cancel,
        text_bytes: 0,
        diagnostics: Vec::new(),
        suppressed: 0,
        architecture: None,
    };
    let (streams, known) = parser.directory(&header)?;
    let stream = |kind: StreamKind| known[kind.index()];

    let system = match stream(StreamKind::SystemInfo) {
        Some(span) => Some(parser.system_info(span)?),
        None => None,
    };
    parser.architecture = system.as_ref().map(|system| system.architecture);
    let modules = match stream(StreamKind::ModuleList) {
        Some(span) => parser.modules(span)?,
        None => Vec::new(),
    };
    let threads = match stream(StreamKind::ThreadList) {
        Some(span) => parser.threads(span)?,
        None => Vec::new(),
    };
    let thread_info = match stream(StreamKind::ThreadInfoList) {
        Some(span) => parser.thread_info(span)?,
        None => Vec::new(),
    };
    let exception = match stream(StreamKind::Exception) {
        Some(span) => Some(parser.exception(span)?),
        None => None,
    };
    let mut regions = Vec::new();
    let listed = match stream(StreamKind::MemoryList) {
        Some(span) => parser.memory_list(span, &mut regions)?,
        None => 0,
    };
    if let Some(span) = stream(StreamKind::Memory64List) {
        parser.memory64_list(span, listed, &mut regions)?;
    }
    let regions = parser.disjoint_regions(regions)?;
    let memory_info = match stream(StreamKind::MemoryInfoList) {
        Some(span) => parser.memory_info(span)?,
        None => Vec::new(),
    };
    let module_order = module_order(&modules)?;

    let mut seen = BTreeSet::new();
    for thread in &threads {
        if !seen.insert(thread.id) {
            parser.note(Diagnostic::DuplicateThreadId {
                thread_id: thread.id,
            });
        }
    }
    if let Some(exception) = &exception
        && stream(StreamKind::ThreadList).is_some()
        && !seen.contains(&exception.thread_id)
    {
        parser.note(Diagnostic::ExceptionThreadNotListed {
            thread_id: exception.thread_id,
        });
    }
    if parser.suppressed > 0 {
        parser.diagnostics.push(Diagnostic::Suppressed {
            count: parser.suppressed,
        });
    }
    Ok(MemoryImage {
        data: bytes,
        header,
        streams,
        system,
        modules,
        threads,
        thread_info,
        exception,
        regions,
        memory_info,
        diagnostics: parser.diagnostics,
        module_order,
    })
}

fn parse_header(bytes: &[u8]) -> Result<Header, MinidumpError> {
    let prefix = bytes.len().min(SIGNATURE.len());
    if bytes[..prefix] != SIGNATURE[..prefix] {
        return Err(MinidumpError::BadSignature);
    }
    let Some(h) = fixed::<HEADER_BYTES>(bytes, 0) else {
        return Err(MinidumpError::HeaderTruncated { len: bytes.len() });
    };
    let version = u32_le(h, 4);
    if version as u16 != VERSION {
        return Err(MinidumpError::UnsupportedVersion {
            version: version as u16,
        });
    }
    Ok(Header {
        version: version as u16,
        implementation_version: (version >> 16) as u16,
        stream_count: u32_le(h, 8),
        directory_offset: u32_le(h, 12),
        checksum: u32_le(h, 16),
        timestamp: u32_le(h, 20),
        flags: u64_le(h, 24),
    })
}

/// Nonempty module indices sorted by base; overlapping modules are an error.
fn module_order(modules: &[Module]) -> Result<Vec<u32>, MinidumpError> {
    let mut order: Vec<u32> = (0..modules.len() as u32)
        .filter(|&index| modules[index as usize].size != 0)
        .collect();
    order.sort_by_key(|&index| (modules[index as usize].base, index));
    for pair in order.windows(2) {
        let (first, second) = (&modules[pair[0] as usize], &modules[pair[1] as usize]);
        if first.range().end > second.base {
            return Err(MinidumpError::Overlap {
                what: Structure::Module,
                first: first.range(),
                second: second.range(),
            });
        }
    }
    Ok(order)
}

struct Parser<'a, 'c> {
    data: &'a [u8],
    limits: Limits,
    cancel: Cancellation<'c>,
    text_bytes: usize,
    diagnostics: Vec<Diagnostic>,
    suppressed: u64,
    architecture: Option<Architecture>,
}

impl<'a> Parser<'a, '_> {
    fn file_len(&self) -> u64 {
        self.data.len() as u64
    }

    /// A location descriptor, which must lie inside the file.
    fn span(&self, what: Structure, offset: u64, size: u64) -> Result<Span, MinidumpError> {
        match offset.checked_add(size) {
            Some(end) if end <= self.file_len() => Ok(Span {
                offset: offset as usize,
                len: size as usize,
            }),
            _ => Err(MinidumpError::OutOfBounds {
                what,
                offset,
                size,
                file_len: self.file_len(),
            }),
        }
    }

    fn bytes(&self, span: Span) -> &'a [u8] {
        self.data.get(span.range()).unwrap_or_default()
    }

    fn tick(&self, index: usize) -> Result<(), Cancelled> {
        if index.is_multiple_of(CANCEL_STRIDE) {
            self.cancel.check()
        } else {
            Ok(())
        }
    }

    fn note(&mut self, diagnostic: Diagnostic) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(diagnostic);
        } else {
            self.suppressed += 1;
        }
    }

    fn limit(&self, kind: LimitKind, count: u64, limit: usize) -> Result<(), MinidumpError> {
        let limit = limit as u64;
        if count > limit {
            return Err(MinidumpError::LimitExceeded { kind, count, limit });
        }
        Ok(())
    }

    fn charge_text(&mut self, bytes: usize) -> Result<(), MinidumpError> {
        let total = self.text_bytes.saturating_add(bytes);
        if total > self.limits.text_bytes {
            return Err(MinidumpError::LimitExceeded {
                kind: LimitKind::TextBytes,
                count: total as u64,
                limit: self.limits.text_bytes as u64,
            });
        }
        self.text_bytes = total;
        Ok(())
    }

    fn directory(
        &mut self,
        header: &Header,
    ) -> Result<(Vec<StreamEntry>, [Option<Span>; 8]), MinidumpError> {
        let count = header.stream_count;
        self.limit(LimitKind::Streams, count.into(), self.limits.streams)?;
        let table = self.span(
            Structure::Directory,
            header.directory_offset.into(),
            u64::from(count) * DIRECTORY_ENTRY_BYTES as u64,
        )?;
        let table = self.bytes(table);
        let mut entries = Vec::with_capacity(count as usize);
        let mut known = [None; 8];
        for (index, entry) in table
            .as_chunks::<DIRECTORY_ENTRY_BYTES>()
            .0
            .iter()
            .enumerate()
        {
            self.tick(index)?;
            let stream_type = u32_le(entry, 0);
            let span = self.span(
                Structure::Stream { stream_type },
                u32_le(entry, 8).into(),
                u32_le(entry, 4).into(),
            )?;
            if stream_type == UNUSED_STREAM {
                continue;
            }
            let kind = StreamKind::from_type(stream_type);
            if let Some(kind) = kind {
                let slot = &mut known[kind.index()];
                if slot.is_some() {
                    return Err(MinidumpError::DuplicateStream { stream: kind });
                }
                *slot = Some(span);
            }
            entries.push(StreamEntry {
                index: index as u32,
                stream_type,
                kind,
                span,
            });
        }
        Ok((entries, known))
    }

    /// A `MINIDUMP_STRING` (u32 byte length, UTF-16LE text) at `offset`.
    fn utf16_string(&mut self, what: Structure, offset: u32) -> Result<String, MinidumpError> {
        let offset = u64::from(offset);
        let len = u32_le(self.bytes(self.span(what, offset, 4)?), 0);
        if !len.is_multiple_of(2) {
            return Err(MinidumpError::OddStringLength { what, offset, len });
        }
        self.limit(LimitKind::StringBytes, len.into(), self.limits.string_bytes)?;
        let body = self.bytes(self.span(what, offset + 4, len.into())?);
        // Charge the encoded bytes before decoding them, so a string that
        // decodes to little or nothing still pays for the work, however many
        // structures point at it. Text that decodes to more pays the rest.
        let encoded = body.len();
        self.charge_text(encoded)?;
        let mut units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        let text = label(char::decode_utf16(units).map(|unit| unit.unwrap_or('\u{FFFD}')));
        self.charge_text(text.len().saturating_sub(encoded))?;
        Ok(text)
    }

    fn system_info(&mut self, span: Span) -> Result<SystemInfo, MinidumpError> {
        let body = self.bytes(span);
        let s = fixed::<SYSTEM_INFO_BYTES>(body, 0).ok_or(MinidumpError::StreamSize {
            stream: StreamKind::SystemInfo,
            count: 1,
            expected: SYSTEM_INFO_BYTES as u64,
            actual: body.len() as u64,
        })?;
        let csd_offset = u32_le(s, 24);
        let csd_version = match csd_offset {
            0 => None,
            offset => Some(self.utf16_string(Structure::CsdVersion, offset)?),
        };
        let mut cpu = [0; 6];
        for (index, word) in cpu.iter_mut().enumerate() {
            *word = u32_le(s, 32 + 4 * index);
        }
        Ok(SystemInfo {
            architecture: Architecture::from_raw(u16_le(s, 0)),
            processor_architecture: u16_le(s, 0),
            processor_level: u16_le(s, 2),
            processor_revision: u16_le(s, 4),
            processors: s[6],
            product_type: s[7],
            major_version: u32_le(s, 8),
            minor_version: u32_le(s, 12),
            build_number: u32_le(s, 16),
            platform_id: u32_le(s, 20),
            csd_version,
            suite_mask: u16_le(s, 28),
            cpu,
        })
    }

    /// The entries of a list that starts with a u32 count: at offset 4, or
    /// at 8 when the writer padded the count to 8 bytes, as some 64-bit
    /// writers do. Any other stream size is an error.
    fn list<'s>(
        &self,
        stream: StreamKind,
        body: &'s [u8],
        kind: LimitKind,
        limit: usize,
        entry: usize,
    ) -> Result<std::slice::ChunksExact<'s, u8>, MinidumpError> {
        let actual = body.len() as u64;
        let Some(count) = fixed::<4>(body, 0).map(|count| u32_le(count, 0)) else {
            return Err(MinidumpError::StreamSize {
                stream,
                count: 0,
                expected: 4,
                actual,
            });
        };
        let count = u64::from(count);
        self.limit(kind, count, limit)?;
        let table = count * entry as u64;
        let start = if actual == 4 + table {
            4
        } else if actual == 8 + table {
            8
        } else {
            return Err(MinidumpError::StreamSize {
                stream,
                count,
                expected: 4 + table,
                actual,
            });
        };
        Ok(body[start..].chunks_exact(entry))
    }

    fn modules(&mut self, span: Span) -> Result<Vec<Module>, MinidumpError> {
        let entries = self.list(
            StreamKind::ModuleList,
            self.bytes(span),
            LimitKind::Modules,
            self.limits.modules,
            MODULE_BYTES,
        )?;
        let mut modules = Vec::with_capacity(entries.len());
        for (index, e) in entries.enumerate() {
            self.tick(index)?;
            let base = u64_le(e, 0);
            let size = u32_le(e, 8);
            if base.checked_add(size.into()).is_none() {
                return Err(MinidumpError::AddressOverflow {
                    what: Structure::Module,
                    start: base,
                    size: size.into(),
                });
            }
            let version = (u32_le(e, 24) == FIXED_FILE_INFO_SIGNATURE).then(|| FixedFileInfo {
                struct_version: u32_le(e, 28),
                file_version: (u64::from(u32_le(e, 32)) << 32) | u64::from(u32_le(e, 36)),
                product_version: (u64::from(u32_le(e, 40)) << 32) | u64::from(u32_le(e, 44)),
                flags_mask: u32_le(e, 48),
                flags: u32_le(e, 52),
                os: u32_le(e, 56),
                file_type: u32_le(e, 60),
                file_subtype: u32_le(e, 64),
                date: (u64::from(u32_le(e, 68)) << 32) | u64::from(u32_le(e, 72)),
            });
            let codeview = self.span(
                Structure::CodeView,
                u32_le(e, 80).into(),
                u32_le(e, 76).into(),
            )?;
            let misc = self.span(
                Structure::MiscRecord,
                u32_le(e, 88).into(),
                u32_le(e, 84).into(),
            )?;
            let name = match u32_le(e, 20) {
                0 => String::new(),
                offset => self.utf16_string(Structure::ModuleName, offset)?,
            };
            let codeview = if codeview.is_empty() {
                None
            } else {
                self.codeview(index as u32, codeview)?
            };
            modules.push(Module {
                base,
                size,
                checksum: u32_le(e, 12),
                timestamp: u32_le(e, 16),
                name,
                version,
                codeview,
                misc_record: (!misc.is_empty()).then_some(misc),
            });
        }
        Ok(modules)
    }

    fn codeview(&mut self, module: u32, span: Span) -> Result<Option<CodeView>, MinidumpError> {
        let record = self.bytes(span);
        let Some(signature) = fixed::<4>(record, 0).map(|bytes| u32_le(bytes, 0)) else {
            self.note(Diagnostic::CodeViewTruncated {
                module,
                len: record.len(),
            });
            return Ok(None);
        };
        let header = match &record[..4] {
            b"RSDS" => RSDS_HEADER_BYTES,
            b"NB10" => NB10_HEADER_BYTES,
            _ => {
                self.note(Diagnostic::CodeViewUnrecognized { module, signature });
                return Ok(Some(CodeView::Other { signature, span }));
            }
        };
        if record.len() < header {
            self.note(Diagnostic::CodeViewTruncated {
                module,
                len: record.len(),
            });
            return Ok(Some(CodeView::Other { signature, span }));
        }
        let tail = &record[header..];
        let name = &tail[..tail
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(tail.len())];
        self.limit(
            LimitKind::StringBytes,
            name.len() as u64,
            self.limits.string_bytes,
        )?;
        // Lossy UTF-8 and escaping never shrink the text, so its length is at
        // least the name's length in the record: the bytes scanned, less the
        // terminator.
        let pdb_name = label(String::from_utf8_lossy(name).chars());
        self.charge_text(pdb_name.len())?;
        Ok(Some(if header == RSDS_HEADER_BYTES {
            CodeView::Pdb70 {
                guid: guid_text(&record[4..20]),
                age: u32_le(record, 20),
                pdb_name,
                span,
            }
        } else {
            CodeView::Pdb20 {
                signature: u32_le(record, 8),
                age: u32_le(record, 12),
                pdb_name,
                span,
            }
        }))
    }

    fn context(
        &mut self,
        what: Structure,
        size: u32,
        offset: u32,
        thread_id: u32,
        exception: bool,
    ) -> Result<Option<Context>, MinidumpError> {
        let span = self.span(what, offset.into(), size.into())?;
        if span.is_empty() {
            return Ok(None);
        }
        let bytes = self.bytes(span);
        let decoded = match self.architecture {
            None => Err(ContextIssue::NoSystemInfo),
            Some(Architecture::X64) => fixed::<X64_CONTEXT_BYTES>(bytes, 0)
                .map(|c| Registers::X64(X64Registers::parse(c)))
                .ok_or(ContextIssue::TooSmall),
            Some(Architecture::X86) => fixed::<X86_CONTEXT_BYTES>(bytes, 0)
                .map(|c| Registers::X86(X86Registers::parse(c)))
                .ok_or(ContextIssue::TooSmall),
            Some(_) => Err(ContextIssue::UnsupportedArchitecture),
        };
        let registers = match decoded {
            Ok(registers) => Some(registers),
            Err(reason) => {
                self.note(Diagnostic::ContextUndecoded {
                    thread_id,
                    exception,
                    len: span.len,
                    reason,
                });
                None
            }
        };
        Ok(Some(Context { span, registers }))
    }

    fn threads(&mut self, span: Span) -> Result<Vec<Thread>, MinidumpError> {
        let entries = self.list(
            StreamKind::ThreadList,
            self.bytes(span),
            LimitKind::Threads,
            self.limits.threads,
            THREAD_BYTES,
        )?;
        let mut threads = Vec::with_capacity(entries.len());
        for (index, e) in entries.enumerate() {
            self.tick(index)?;
            let id = u32_le(e, 0);
            let stack_start = u64_le(e, 24);
            let stack_size = u32_le(e, 32);
            let stack = self.span(
                Structure::ThreadStack,
                u32_le(e, 36).into(),
                stack_size.into(),
            )?;
            if stack_start.checked_add(stack_size.into()).is_none() {
                return Err(MinidumpError::AddressOverflow {
                    what: Structure::ThreadStack,
                    start: stack_start,
                    size: stack_size.into(),
                });
            }
            let context = self.context(
                Structure::ThreadContext,
                u32_le(e, 40),
                u32_le(e, 44),
                id,
                false,
            )?;
            threads.push(Thread {
                id,
                suspend_count: u32_le(e, 4),
                priority_class: u32_le(e, 8),
                priority: u32_le(e, 12),
                teb: u64_le(e, 16),
                stack: MemoryDescriptor {
                    start: stack_start,
                    span: stack,
                },
                context,
            });
        }
        Ok(threads)
    }

    /// The entries of a list whose header states its own header and entry
    /// sizes (memory info and thread info). Trailing bytes are ignored.
    fn sized_list<'s>(
        &self,
        stream: StreamKind,
        body: &'s [u8],
        (header_bytes, entry_bytes, count): (u32, u32, u64),
        (kind, limit): (LimitKind, usize),
        (min_header, min_entry): (u32, u32),
    ) -> Result<std::slice::ChunksExact<'s, u8>, MinidumpError> {
        if header_bytes < min_header || entry_bytes < min_entry {
            return Err(MinidumpError::EntrySize {
                stream,
                header: header_bytes,
                entry: entry_bytes,
                min_header,
                min_entry,
            });
        }
        self.limit(kind, count, limit)?;
        let needed = count
            .checked_mul(entry_bytes.into())
            .and_then(|table| table.checked_add(header_bytes.into()));
        let actual = body.len() as u64;
        match needed {
            Some(needed) if needed <= actual => {
                Ok(body[header_bytes as usize..needed as usize].chunks_exact(entry_bytes as usize))
            }
            _ => Err(MinidumpError::StreamSize {
                stream,
                count,
                expected: needed.unwrap_or(u64::MAX),
                actual,
            }),
        }
    }

    fn thread_info(&mut self, span: Span) -> Result<Vec<ThreadInfo>, MinidumpError> {
        let stream = StreamKind::ThreadInfoList;
        let body = self.bytes(span);
        let Some(h) = fixed::<{ THREAD_INFO_HEADER_BYTES as usize }>(body, 0) else {
            return Err(MinidumpError::StreamSize {
                stream,
                count: 0,
                expected: THREAD_INFO_HEADER_BYTES.into(),
                actual: body.len() as u64,
            });
        };
        let entries = self.sized_list(
            stream,
            body,
            (u32_le(h, 0), u32_le(h, 4), u32_le(h, 8).into()),
            (LimitKind::ThreadInfo, self.limits.threads),
            (THREAD_INFO_HEADER_BYTES, THREAD_INFO_BYTES),
        )?;
        let mut info = Vec::with_capacity(entries.len());
        for (index, e) in entries.enumerate() {
            self.tick(index)?;
            info.push(ThreadInfo {
                thread_id: u32_le(e, 0),
                dump_flags: u32_le(e, 4),
                dump_error: u32_le(e, 8),
                exit_status: u32_le(e, 12),
                create_time: u64_le(e, 16),
                exit_time: u64_le(e, 24),
                kernel_time: u64_le(e, 32),
                user_time: u64_le(e, 40),
                start_address: u64_le(e, 48),
                affinity: u64_le(e, 56),
            });
        }
        Ok(info)
    }

    fn exception(&mut self, span: Span) -> Result<Exception, MinidumpError> {
        let body = self.bytes(span);
        let e = fixed::<EXCEPTION_STREAM_BYTES>(body, 0).ok_or(MinidumpError::StreamSize {
            stream: StreamKind::Exception,
            count: 1,
            expected: EXCEPTION_STREAM_BYTES as u64,
            actual: body.len() as u64,
        })?;
        let thread_id = u32_le(e, 0);
        let count = u32_le(e, 32);
        if count > EXCEPTION_PARAMETERS {
            return Err(MinidumpError::ExceptionParameters { count });
        }
        let parameters = (0..count as usize)
            .map(|index| u64_le(e, 40 + 8 * index))
            .collect();
        let context = self.context(
            Structure::ExceptionContext,
            u32_le(e, 160),
            u32_le(e, 164),
            thread_id,
            true,
        )?;
        Ok(Exception {
            thread_id,
            code: u32_le(e, 8),
            flags: u32_le(e, 12),
            record: u64_le(e, 16),
            address: u64_le(e, 24),
            parameters,
            context,
        })
    }

    fn push_region(
        &mut self,
        regions: &mut Vec<Region>,
        what: Structure,
        start: u64,
        span: Span,
        source: RegionSource,
        index: u32,
    ) -> Result<(), MinidumpError> {
        if start.checked_add(span.len as u64).is_none() {
            return Err(MinidumpError::AddressOverflow {
                what,
                start,
                size: span.len as u64,
            });
        }
        if span.is_empty() {
            self.note(Diagnostic::EmptyRegion {
                source,
                index,
                start,
            });
        } else {
            regions.push(Region {
                start,
                span,
                source,
                index,
            });
        }
        Ok(())
    }

    /// Returns the declared descriptor count, empty ones included, which the
    /// Memory64 list shares the region budget with.
    fn memory_list(
        &mut self,
        span: Span,
        regions: &mut Vec<Region>,
    ) -> Result<usize, MinidumpError> {
        let entries = self.list(
            StreamKind::MemoryList,
            self.bytes(span),
            LimitKind::Regions,
            self.limits.regions,
            MEMORY_DESCRIPTOR_BYTES,
        )?;
        let declared = entries.len();
        regions.reserve(declared);
        for (index, e) in entries.enumerate() {
            self.tick(index)?;
            let span = self.span(Structure::Memory, u32_le(e, 12).into(), u32_le(e, 8).into())?;
            self.push_region(
                regions,
                Structure::Memory,
                u64_le(e, 0),
                span,
                RegionSource::MemoryList,
                index as u32,
            )?;
        }
        Ok(declared)
    }

    /// `listed` is the memory list's declared count, charged to the same
    /// budget.
    fn memory64_list(
        &mut self,
        span: Span,
        listed: usize,
        regions: &mut Vec<Region>,
    ) -> Result<(), MinidumpError> {
        let stream = StreamKind::Memory64List;
        let body = self.bytes(span);
        let actual = body.len() as u64;
        let Some(h) = fixed::<MEMORY64_HEADER_BYTES>(body, 0) else {
            return Err(MinidumpError::StreamSize {
                stream,
                count: 0,
                expected: MEMORY64_HEADER_BYTES as u64,
                actual,
            });
        };
        let count = u64_le(h, 0);
        self.limit(
            LimitKind::Regions,
            count.saturating_add(listed as u64),
            self.limits.regions,
        )?;
        let expected = count
            .checked_mul(MEMORY64_DESCRIPTOR_BYTES as u64)
            .and_then(|table| table.checked_add(MEMORY64_HEADER_BYTES as u64));
        if expected != Some(actual) {
            return Err(MinidumpError::StreamSize {
                stream,
                count,
                expected: expected.unwrap_or(u64::MAX),
                actual,
            });
        }
        let entries = body[MEMORY64_HEADER_BYTES..]
            .as_chunks::<MEMORY64_DESCRIPTOR_BYTES>()
            .0;
        regions.reserve(entries.len());
        let mut offset = u64_le(h, 8);
        for (index, e) in entries.iter().enumerate() {
            self.tick(index)?;
            let size = u64_le(e, 8);
            let span = self.span(Structure::Memory64Data, offset, size)?;
            offset += size;
            self.push_region(
                regions,
                Structure::Memory64Data,
                u64_le(e, 0),
                span,
                RegionSource::Memory64List,
                index as u32,
            )?;
        }
        Ok(())
    }

    /// Sort the regions and reject overlaps, keeping one copy of a range the
    /// two lists hold with equal bytes.
    ///
    /// A kept region absorbs at most one duplicate, so a range either list
    /// holds twice is an overlap. The kept copy is the Memory64 one (it sorts
    /// first), whose bytes no other Memory64 range shares, so the comparisons
    /// read each file byte at most once, however many memory list
    /// descriptors point at the same bytes.
    fn disjoint_regions(&mut self, mut regions: Vec<Region>) -> Result<Vec<Region>, MinidumpError> {
        regions.sort_by_key(|region| (region.start, region.len(), region.source, region.index));
        let mut kept: Vec<Region> = Vec::with_capacity(regions.len());
        // Whether the last kept region has already absorbed its duplicate.
        let mut absorbed = false;
        for (index, region) in regions.into_iter().enumerate() {
            self.tick(index)?;
            if let Some(last) = kept.last()
                && last.end() > region.start
            {
                let duplicate = !absorbed
                    && last.start == region.start
                    && last.len() == region.len()
                    && last.source != region.source
                    && self.bytes(last.span) == self.bytes(region.span);
                if !duplicate {
                    return Err(MinidumpError::Overlap {
                        what: Structure::Memory,
                        first: last.range(),
                        second: region.range(),
                    });
                }
                absorbed = true;
                self.note(Diagnostic::DuplicateRegion {
                    start: region.start,
                    len: region.len(),
                });
                continue;
            }
            kept.push(region);
            absorbed = false;
        }
        Ok(kept)
    }

    fn memory_info(&mut self, span: Span) -> Result<Vec<MemoryInfo>, MinidumpError> {
        let stream = StreamKind::MemoryInfoList;
        let body = self.bytes(span);
        let Some(h) = fixed::<{ MEMORY_INFO_HEADER_BYTES as usize }>(body, 0) else {
            return Err(MinidumpError::StreamSize {
                stream,
                count: 0,
                expected: MEMORY_INFO_HEADER_BYTES.into(),
                actual: body.len() as u64,
            });
        };
        let entries = self.sized_list(
            stream,
            body,
            (u32_le(h, 0), u32_le(h, 4), u64_le(h, 8)),
            (LimitKind::MemoryInfo, self.limits.memory_info),
            (MEMORY_INFO_HEADER_BYTES, MEMORY_INFO_BYTES),
        )?;
        let mut info = Vec::with_capacity(entries.len());
        for (index, e) in entries.enumerate() {
            self.tick(index)?;
            let base = u64_le(e, 0);
            let size = u64_le(e, 24);
            if base.checked_add(size).is_none() {
                return Err(MinidumpError::AddressOverflow {
                    what: Structure::MemoryInfo,
                    start: base,
                    size,
                });
            }
            if size == 0 {
                self.note(Diagnostic::EmptyMemoryInfo {
                    index: index as u64,
                    base,
                });
                continue;
            }
            info.push(MemoryInfo {
                base,
                allocation_base: u64_le(e, 8),
                allocation_protect: u32_le(e, 16),
                size,
                state: u32_le(e, 32),
                protect: u32_le(e, 36),
                kind: u32_le(e, 40),
            });
        }
        info.sort_by_key(|entry| entry.base);
        for pair in info.windows(2) {
            if pair[0].end() > pair[1].base {
                return Err(MinidumpError::Overlap {
                    what: Structure::MemoryInfo,
                    first: pair[0].range(),
                    second: pair[1].range(),
                });
            }
        }
        Ok(info)
    }
}

/// `bytes[offset..offset + N]` as an array, when the input holds it. Field
/// reads below index such arrays, or `chunks_exact` entries, at constant
/// offsets inside the structure size.
fn fixed<const N: usize>(bytes: &[u8], offset: usize) -> Option<&[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn u16_le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn u64_le(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32_le(bytes, at)) | (u64::from(u32_le(bytes, at + 4)) << 32)
}

/// Text with control characters escaped, so a label cannot carry them.
fn label(chars: impl Iterator<Item = char>) -> String {
    let mut text = String::new();
    for character in chars {
        if character.is_control() {
            text.extend(character.escape_unicode());
        } else {
            text.push(character);
        }
    }
    text
}

/// A GUID in registry form, as `pe::codeview` writes it.
fn guid_text(raw: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32_le(raw, 0),
        u16_le(raw, 4),
        u16_le(raw, 6),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

/// `u64` values as `0x`-prefixed hex strings, so addresses, `FILETIME`s and
/// packed versions above 2^53 survive JSON consumers that read numbers as
/// doubles (as `trace` does).
mod hex {
    use serde::Serializer;

    pub(super) fn u64<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{value:#x}"))
    }

    pub(super) fn u64_slice<S: Serializer>(
        values: &[u64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(values.iter().map(|value| format!("{value:#x}")))
    }
}

/// Test-only minidump writer (T08-P3), used by this module's tests and by
/// later in-crate tests that need a dump (T08-M7, M17; T06-M17; T20-M21).
///
/// It uses only `std` and none of the reader's code, so it can move to
/// `rust/test-support/` when another test crate needs it (master plan C30).
/// The layout is deterministic: the header, the directory, the stream bodies
/// in a fixed order (system info, modules, threads, thread info, exception,
/// memory list, memory info, extra streams, Memory64 list), then strings,
/// CodeView records, stacks, contexts and memory list bytes in the order the
/// bodies name them, each 8-byte aligned, and the Memory64 bytes last.
/// [`Layout`] reports where each piece landed so tests can corrupt exact
/// fields. A stream is written only when it has entries.
#[cfg(test)]
pub(crate) mod test_writer {
    #![allow(dead_code)]

    pub(crate) const THREAD_LIST: u32 = 3;
    pub(crate) const MODULE_LIST: u32 = 4;
    pub(crate) const MEMORY_LIST: u32 = 5;
    pub(crate) const EXCEPTION: u32 = 6;
    pub(crate) const SYSTEM_INFO: u32 = 7;
    pub(crate) const MEMORY64_LIST: u32 = 9;
    pub(crate) const MEMORY_INFO_LIST: u32 = 16;
    pub(crate) const THREAD_INFO_LIST: u32 = 17;

    pub(crate) const PROCESSOR_INTEL: u16 = 0;
    pub(crate) const PROCESSOR_AMD64: u16 = 9;
    pub(crate) const PROCESSOR_ARM64: u16 = 12;

    #[derive(Debug, Clone)]
    pub(crate) struct System {
        pub(crate) processor_architecture: u16,
        pub(crate) build: u32,
        pub(crate) processors: u8,
        pub(crate) csd_version: Option<String>,
    }

    impl System {
        pub(crate) fn with_architecture(processor_architecture: u16) -> Self {
            Self {
                processor_architecture,
                build: 26100,
                processors: 4,
                csd_version: None,
            }
        }
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct ModuleSpec {
        pub(crate) base: u64,
        pub(crate) size: u32,
        pub(crate) checksum: u32,
        pub(crate) timestamp: u32,
        pub(crate) name: String,
        /// `(MS << 32) | LS`; `None` writes a zeroed `VS_FIXEDFILEINFO`.
        pub(crate) file_version: Option<u64>,
        pub(crate) codeview: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct ThreadSpec {
        pub(crate) id: u32,
        pub(crate) suspend_count: u32,
        pub(crate) teb: u64,
        pub(crate) stack: Option<(u64, Vec<u8>)>,
        pub(crate) context: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct ThreadInfoSpec {
        pub(crate) id: u32,
        pub(crate) exit_status: u32,
        pub(crate) start_address: u64,
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct ExceptionSpec {
        pub(crate) thread_id: u32,
        pub(crate) code: u32,
        pub(crate) flags: u32,
        pub(crate) address: u64,
        /// More than 15 is written as a count with only 15 values.
        pub(crate) parameters: Vec<u64>,
        pub(crate) context: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct MemoryInfoSpec {
        pub(crate) base: u64,
        pub(crate) allocation_base: u64,
        pub(crate) allocation_protect: u32,
        pub(crate) size: u64,
        pub(crate) state: u32,
        pub(crate) protect: u32,
        pub(crate) kind: u32,
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct DumpBuilder {
        pub(crate) system: Option<System>,
        pub(crate) modules: Vec<ModuleSpec>,
        pub(crate) threads: Vec<ThreadSpec>,
        pub(crate) thread_info: Vec<ThreadInfoSpec>,
        pub(crate) exception: Option<ExceptionSpec>,
        /// `MemoryListStream` ranges: start address and bytes.
        pub(crate) memory: Vec<(u64, Vec<u8>)>,
        /// `Memory64ListStream` ranges, stored contiguously at the end.
        pub(crate) memory64: Vec<(u64, Vec<u8>)>,
        pub(crate) memory_info: Vec<MemoryInfoSpec>,
        /// Raw streams written after the memory info list.
        pub(crate) extra_streams: Vec<(u32, Vec<u8>)>,
        /// Pad the u32 count of the thread, module and memory lists to 8
        /// bytes, as some 64-bit writers do.
        pub(crate) pad_list_counts: bool,
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct Layout {
        pub(crate) directory: usize,
        /// `(stream type, offset, length)` in directory order.
        pub(crate) streams: Vec<(u32, usize, usize)>,
        pub(crate) module_names: Vec<usize>,
        pub(crate) codeview: Vec<Option<usize>>,
        pub(crate) thread_stacks: Vec<Option<usize>>,
        pub(crate) thread_contexts: Vec<Option<usize>>,
        pub(crate) exception_context: Option<usize>,
        pub(crate) memory: Vec<usize>,
        pub(crate) memory64: Vec<usize>,
        pub(crate) csd_version: Option<usize>,
    }

    impl Layout {
        /// Offset and length of a stream the dump holds.
        pub(crate) fn stream(&self, stream_type: u32) -> (usize, usize) {
            self.streams
                .iter()
                .find(|(ty, _, _)| *ty == stream_type)
                .map(|&(_, offset, len)| (offset, len))
                .expect("stream is in the dump")
        }

        /// Offset of a directory entry.
        pub(crate) fn directory_entry(&self, stream_type: u32) -> usize {
            let slot = self
                .streams
                .iter()
                .position(|(ty, _, _)| *ty == stream_type)
                .expect("stream is in the dump");
            self.directory + 12 * slot
        }
    }

    pub(crate) struct BuiltDump {
        pub(crate) bytes: Vec<u8>,
        pub(crate) layout: Layout,
    }

    /// An `RSDS` CodeView record.
    pub(crate) fn rsds(guid: [u8; 16], age: u32, pdb: &str) -> Vec<u8> {
        let mut record = b"RSDS".to_vec();
        record.extend_from_slice(&guid);
        record.extend_from_slice(&age.to_le_bytes());
        record.extend_from_slice(pdb.as_bytes());
        record.push(0);
        record
    }

    /// An `NB10` CodeView record.
    pub(crate) fn nb10(signature: u32, age: u32, pdb: &str) -> Vec<u8> {
        let mut record = b"NB10".to_vec();
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(&signature.to_le_bytes());
        record.extend_from_slice(&age.to_le_bytes());
        record.extend_from_slice(pdb.as_bytes());
        record.push(0);
        record
    }

    /// A 1,232-byte x64 `CONTEXT` with `CONTEXT_AMD64 | CONTROL | INTEGER |
    /// SEGMENTS`. `gprs` is in encoding order: rax, rcx, rdx, rbx, rsp, rbp,
    /// rsi, rdi, r8 to r15.
    pub(crate) fn x64_context(gprs: [u64; 16], rip: u64, eflags: u32) -> Vec<u8> {
        let mut context = vec![0; 0x4D0];
        set_u32(&mut context, 0x30, 0x0010_0007);
        set_u16(&mut context, 0x38, 0x33);
        set_u16(&mut context, 0x3A, 0x2B);
        set_u16(&mut context, 0x3C, 0x2B);
        set_u16(&mut context, 0x3E, 0x53);
        set_u16(&mut context, 0x40, 0x2B);
        set_u16(&mut context, 0x42, 0x2B);
        set_u32(&mut context, 0x44, eflags);
        for (index, value) in gprs.into_iter().enumerate() {
            set_u64(&mut context, 0x78 + 8 * index, value);
        }
        set_u64(&mut context, 0xF8, rip);
        context
    }

    /// A 716-byte x86 `CONTEXT` with `CONTEXT_i386 | CONTROL | INTEGER |
    /// SEGMENTS`. `gprs` is eax, ecx, edx, ebx, esp, ebp, esi, edi.
    pub(crate) fn x86_context(gprs: [u32; 8], eip: u32, eflags: u32) -> Vec<u8> {
        let mut context = vec![0; 0x2CC];
        set_u32(&mut context, 0, 0x0001_0007);
        let offsets = [0xB0, 0xAC, 0xA8, 0xA4, 0xC4, 0xB4, 0xA0, 0x9C];
        for (offset, value) in offsets.into_iter().zip(gprs) {
            set_u32(&mut context, offset, value);
        }
        set_u32(&mut context, 0x8C, 0x2B);
        set_u32(&mut context, 0x90, 0x53);
        set_u32(&mut context, 0x94, 0x2B);
        set_u32(&mut context, 0x98, 0x2B);
        set_u32(&mut context, 0xB8, eip);
        set_u32(&mut context, 0xBC, 0x23);
        set_u32(&mut context, 0xC0, eflags);
        set_u32(&mut context, 0xC8, 0x2B);
        context
    }

    pub(crate) fn set_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn set_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn set_u64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn align(out: &mut Vec<u8>, to: usize) {
        out.resize(out.len().next_multiple_of(to), 0);
    }

    fn len32(bytes: &[u8]) -> u32 {
        u32::try_from(bytes.len()).expect("test blob fits a u32 size")
    }

    /// A `MINIDUMP_STRING` with its two-byte terminator.
    fn minidump_string(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut bytes = Vec::with_capacity(4 + 2 * units.len() + 2);
        put_u32(&mut bytes, 2 * units.len() as u32);
        for unit in units {
            put_u16(&mut bytes, unit);
        }
        put_u16(&mut bytes, 0);
        bytes
    }

    #[derive(Clone, Copy)]
    enum Track {
        ModuleName(usize),
        CodeView(usize),
        Stack(usize),
        Context(usize),
        ExceptionContext,
        Memory(usize),
        Csd,
    }

    /// Bytes placed after the stream bodies, whose offset is patched into
    /// the u32 at `rva_at`.
    struct Fixup {
        rva_at: usize,
        data: Vec<u8>,
        track: Track,
    }

    /// Write a location descriptor's size now and queue its data.
    fn location(out: &mut Vec<u8>, fixups: &mut Vec<Fixup>, data: Option<&[u8]>, track: Track) {
        match data {
            Some(data) => {
                put_u32(out, len32(data));
                fixups.push(Fixup {
                    rva_at: out.len(),
                    data: data.to_vec(),
                    track,
                });
                put_u32(out, 0);
            }
            None => {
                put_u32(out, 0);
                put_u32(out, 0);
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Part {
        System,
        Modules,
        Threads,
        ThreadInfo,
        Exception,
        Memory,
        MemoryInfo,
        Extra(usize),
        Memory64,
    }

    impl DumpBuilder {
        fn parts(&self) -> Vec<(u32, Part)> {
            let mut parts = Vec::new();
            let mut add = |present: bool, ty, part| {
                if present {
                    parts.push((ty, part));
                }
            };
            add(self.system.is_some(), SYSTEM_INFO, Part::System);
            add(!self.modules.is_empty(), MODULE_LIST, Part::Modules);
            add(!self.threads.is_empty(), THREAD_LIST, Part::Threads);
            add(
                !self.thread_info.is_empty(),
                THREAD_INFO_LIST,
                Part::ThreadInfo,
            );
            add(self.exception.is_some(), EXCEPTION, Part::Exception);
            add(!self.memory.is_empty(), MEMORY_LIST, Part::Memory);
            add(
                !self.memory_info.is_empty(),
                MEMORY_INFO_LIST,
                Part::MemoryInfo,
            );
            for (index, (ty, _)) in self.extra_streams.iter().enumerate() {
                parts.push((*ty, Part::Extra(index)));
            }
            if !self.memory64.is_empty() {
                parts.push((MEMORY64_LIST, Part::Memory64));
            }
            parts
        }

        fn list_count(&self, out: &mut Vec<u8>, count: usize) {
            put_u32(out, count as u32);
            if self.pad_list_counts {
                put_u32(out, 0);
            }
        }

        pub(crate) fn build(&self) -> BuiltDump {
            let parts = self.parts();
            let mut out = Vec::new();
            out.extend_from_slice(b"MDMP");
            put_u32(&mut out, 0xA793);
            put_u32(&mut out, parts.len() as u32);
            put_u32(&mut out, 32);
            put_u32(&mut out, 0);
            put_u32(&mut out, 0x6543_2100);
            put_u64(&mut out, if self.memory64.is_empty() { 0 } else { 2 });
            out.resize(32 + 12 * parts.len(), 0);
            let mut layout = Layout {
                directory: 32,
                module_names: vec![0; self.modules.len()],
                codeview: vec![None; self.modules.len()],
                thread_stacks: vec![None; self.threads.len()],
                thread_contexts: vec![None; self.threads.len()],
                memory: vec![0; self.memory.len()],
                ..Layout::default()
            };
            let mut fixups = Vec::new();
            let mut memory64_base_at = None;
            for (slot, &(ty, part)) in parts.iter().enumerate() {
                align(&mut out, 8);
                let start = out.len();
                match part {
                    Part::System => self.system_info(&mut out, &mut fixups),
                    Part::Modules => self.module_list(&mut out, &mut fixups),
                    Part::Threads => self.thread_list(&mut out, &mut fixups),
                    Part::ThreadInfo => self.thread_info_list(&mut out),
                    Part::Exception => self.exception_stream(&mut out, &mut fixups),
                    Part::Memory => self.memory_list(&mut out, &mut fixups),
                    Part::MemoryInfo => self.memory_info_list(&mut out),
                    Part::Extra(index) => out.extend_from_slice(&self.extra_streams[index].1),
                    Part::Memory64 => memory64_base_at = Some(self.memory64_list(&mut out)),
                }
                let len = out.len() - start;
                let entry = 32 + 12 * slot;
                set_u32(&mut out, entry, ty);
                set_u32(&mut out, entry + 4, len as u32);
                set_u32(&mut out, entry + 8, start as u32);
                layout.streams.push((ty, start, len));
            }
            for fixup in fixups {
                align(&mut out, 8);
                let at = out.len();
                out.extend_from_slice(&fixup.data);
                set_u32(&mut out, fixup.rva_at, at as u32);
                match fixup.track {
                    Track::ModuleName(index) => layout.module_names[index] = at,
                    Track::CodeView(index) => layout.codeview[index] = Some(at),
                    Track::Stack(index) => layout.thread_stacks[index] = Some(at),
                    Track::Context(index) => layout.thread_contexts[index] = Some(at),
                    Track::ExceptionContext => layout.exception_context = Some(at),
                    Track::Memory(index) => layout.memory[index] = at,
                    Track::Csd => layout.csd_version = Some(at),
                }
            }
            if let Some(base_at) = memory64_base_at {
                align(&mut out, 8);
                let base = out.len() as u64;
                set_u64(&mut out, base_at, base);
                for (_, data) in &self.memory64 {
                    layout.memory64.push(out.len());
                    out.extend_from_slice(data);
                }
            }
            BuiltDump { bytes: out, layout }
        }

        fn system_info(&self, out: &mut Vec<u8>, fixups: &mut Vec<Fixup>) {
            let system = self.system.as_ref().expect("system info");
            put_u16(out, system.processor_architecture);
            put_u16(out, 6);
            put_u16(out, 0x5507);
            out.push(system.processors);
            out.push(1);
            put_u32(out, 10);
            put_u32(out, 0);
            put_u32(out, system.build);
            put_u32(out, 2);
            match &system.csd_version {
                Some(text) => {
                    fixups.push(Fixup {
                        rva_at: out.len(),
                        data: minidump_string(text),
                        track: Track::Csd,
                    });
                    put_u32(out, 0);
                }
                None => put_u32(out, 0),
            }
            put_u16(out, 0x100);
            put_u16(out, 0);
            out.extend_from_slice(b"GenuineIntel");
            put_u32(out, 0x000B_0671);
            put_u32(out, 0xBFEB_FBFF);
            put_u32(out, 0);
        }

        fn module_list(&self, out: &mut Vec<u8>, fixups: &mut Vec<Fixup>) {
            self.list_count(out, self.modules.len());
            for (index, module) in self.modules.iter().enumerate() {
                put_u64(out, module.base);
                put_u32(out, module.size);
                put_u32(out, module.checksum);
                put_u32(out, module.timestamp);
                fixups.push(Fixup {
                    rva_at: out.len(),
                    data: minidump_string(&module.name),
                    track: Track::ModuleName(index),
                });
                put_u32(out, 0);
                match module.file_version {
                    Some(version) => {
                        let (ms, ls) = ((version >> 32) as u32, version as u32);
                        for word in [0xFEEF_04BD, 0x1_0000, ms, ls, ms, ls, 0x3F, 0, 0x4_0004] {
                            put_u32(out, word);
                        }
                        for word in [1, 0, 0, 0] {
                            put_u32(out, word);
                        }
                    }
                    None => out.resize(out.len() + 52, 0),
                }
                location(
                    out,
                    fixups,
                    module.codeview.as_deref(),
                    Track::CodeView(index),
                );
                location(out, fixups, None, Track::CodeView(index));
                put_u64(out, 0);
                put_u64(out, 0);
            }
        }

        fn thread_list(&self, out: &mut Vec<u8>, fixups: &mut Vec<Fixup>) {
            self.list_count(out, self.threads.len());
            for (index, thread) in self.threads.iter().enumerate() {
                put_u32(out, thread.id);
                put_u32(out, thread.suspend_count);
                put_u32(out, 0x20);
                put_u32(out, 0);
                put_u64(out, thread.teb);
                put_u64(out, thread.stack.as_ref().map_or(0, |(start, _)| *start));
                let stack = thread.stack.as_ref().map(|(_, bytes)| bytes.as_slice());
                location(out, fixups, stack, Track::Stack(index));
                location(
                    out,
                    fixups,
                    thread.context.as_deref(),
                    Track::Context(index),
                );
            }
        }

        fn thread_info_list(&self, out: &mut Vec<u8>) {
            put_u32(out, 12);
            put_u32(out, 64);
            put_u32(out, self.thread_info.len() as u32);
            for info in &self.thread_info {
                put_u32(out, info.id);
                put_u32(out, 0);
                put_u32(out, 0);
                put_u32(out, info.exit_status);
                for value in [0x01DB_0000_0000_0000, 0, 0x1000, 0x2000] {
                    put_u64(out, value);
                }
                put_u64(out, info.start_address);
                put_u64(out, 1);
            }
        }

        fn exception_stream(&self, out: &mut Vec<u8>, fixups: &mut Vec<Fixup>) {
            let exception = self.exception.as_ref().expect("exception");
            put_u32(out, exception.thread_id);
            put_u32(out, 0);
            put_u32(out, exception.code);
            put_u32(out, exception.flags);
            put_u64(out, 0);
            put_u64(out, exception.address);
            put_u32(out, exception.parameters.len() as u32);
            put_u32(out, 0);
            for index in 0..15 {
                put_u64(out, exception.parameters.get(index).copied().unwrap_or(0));
            }
            location(
                out,
                fixups,
                exception.context.as_deref(),
                Track::ExceptionContext,
            );
        }

        fn memory_list(&self, out: &mut Vec<u8>, fixups: &mut Vec<Fixup>) {
            self.list_count(out, self.memory.len());
            for (index, (start, data)) in self.memory.iter().enumerate() {
                put_u64(out, *start);
                location(out, fixups, Some(data), Track::Memory(index));
            }
        }

        fn memory_info_list(&self, out: &mut Vec<u8>) {
            put_u32(out, 16);
            put_u32(out, 48);
            put_u64(out, self.memory_info.len() as u64);
            for info in &self.memory_info {
                put_u64(out, info.base);
                put_u64(out, info.allocation_base);
                put_u32(out, info.allocation_protect);
                put_u32(out, 0);
                put_u64(out, info.size);
                put_u32(out, info.state);
                put_u32(out, info.protect);
                put_u32(out, info.kind);
                put_u32(out, 0);
            }
        }

        /// Returns the offset of `BaseRva`, patched once the data is placed.
        fn memory64_list(&self, out: &mut Vec<u8>) -> usize {
            put_u64(out, self.memory64.len() as u64);
            let base_at = out.len();
            put_u64(out, 0);
            for (start, data) in &self.memory64 {
                put_u64(out, *start);
                put_u64(out, data.len() as u64);
            }
            base_at
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_writer::{
        self, DumpBuilder, ExceptionSpec, MemoryInfoSpec, ModuleSpec, System, ThreadInfoSpec,
        ThreadSpec, nb10, rsds, set_u32, set_u64, x64_context, x86_context,
    };
    use super::*;
    use crate::test_mutations as mutations;

    fn open(bytes: &[u8]) -> Result<MemoryImage<'_>, MinidumpError> {
        read(bytes, Limits::DEFAULT, Cancellation::NEVER)
    }

    fn put(bytes: &mut [u8], at: usize, data: &[u8]) {
        bytes[at..at + data.len()].copy_from_slice(data);
    }

    fn p16(bytes: &mut [u8], at: usize, value: u16) {
        put(bytes, at, &value.to_le_bytes());
    }

    fn p32(bytes: &mut [u8], at: usize, value: u32) {
        put(bytes, at, &value.to_le_bytes());
    }

    fn p64(bytes: &mut [u8], at: usize, value: u64) {
        put(bytes, at, &value.to_le_bytes());
    }

    /// A dump assembled field by field from the published structure
    /// offsets, independent of the test writer. Layout (file offsets):
    /// header 0x000, directory 0x020 (8 entries), system info 0x080, module
    /// list 0x0B8, thread list 0x128, exception 0x15C, memory list 0x204,
    /// Memory64 list 0x218, memory info list 0x248, thread info list 0x288,
    /// service-pack string 0x2D4, module name 0x2E0, RSDS 0x2F8, thread
    /// context 0x318, exception context 0x7E8, memory list bytes 0xCB8,
    /// Memory64 bytes 0xCF8..0xD28.
    fn golden() -> Vec<u8> {
        let mut b = vec![0u8; 0xD28];
        // MINIDUMP_HEADER
        put(&mut b, 0x000, b"MDMP");
        p32(&mut b, 0x004, 0x1234_A793);
        p32(&mut b, 0x008, 8);
        p32(&mut b, 0x00C, 0x20);
        p32(&mut b, 0x014, 0x5F5E_1000);
        p64(&mut b, 0x018, 0x2);
        // MINIDUMP_DIRECTORY: type, DataSize, Rva
        let directory: [(u32, u32, u32); 8] = [
            (7, 0x38, 0x080),
            (4, 0x70, 0x0B8),
            (3, 0x34, 0x128),
            (6, 0xA8, 0x15C),
            (5, 0x14, 0x204),
            (9, 0x30, 0x218),
            (16, 0x40, 0x248),
            (17, 0x4C, 0x288),
        ];
        for (slot, (ty, size, rva)) in directory.into_iter().enumerate() {
            p32(&mut b, 0x20 + 12 * slot, ty);
            p32(&mut b, 0x24 + 12 * slot, size);
            p32(&mut b, 0x28 + 12 * slot, rva);
        }
        // MINIDUMP_SYSTEM_INFO
        p16(&mut b, 0x080, 9);
        p16(&mut b, 0x082, 6);
        p16(&mut b, 0x084, 0x5507);
        b[0x086] = 8;
        b[0x087] = 1;
        p32(&mut b, 0x088, 10);
        p32(&mut b, 0x090, 26100);
        p32(&mut b, 0x094, 2);
        p32(&mut b, 0x098, 0x2D4);
        p16(&mut b, 0x09C, 0x0100);
        put(&mut b, 0x0A0, b"AuthenticAMD");
        p32(&mut b, 0x0AC, 0x00A2_0F12);
        p32(&mut b, 0x0B0, 0x178B_FBFF);
        // MINIDUMP_MODULE_LIST with one MINIDUMP_MODULE at 0x0BC
        p32(&mut b, 0x0B8, 1);
        p64(&mut b, 0x0BC, 0x7FF6_1234_0000);
        p32(&mut b, 0x0C4, 0x5000);
        p32(&mut b, 0x0C8, 0x0001_2345);
        p32(&mut b, 0x0CC, 0x6000_0000);
        p32(&mut b, 0x0D0, 0x2E0);
        p32(&mut b, 0x0D4, 0xFEEF_04BD);
        p32(&mut b, 0x0D8, 0x0001_0000);
        p32(&mut b, 0x0DC, 0x000A_0000);
        p32(&mut b, 0x0E0, 0x65F4_0001);
        p32(&mut b, 0x0E4, 0x000A_0000);
        p32(&mut b, 0x0E8, 0x65F4_0001);
        p32(&mut b, 0x0EC, 0x3F);
        p32(&mut b, 0x0F4, 0x0004_0004);
        p32(&mut b, 0x0F8, 1);
        p32(&mut b, 0x108, 0x1E);
        p32(&mut b, 0x10C, 0x2F8);
        // MINIDUMP_THREAD_LIST with one MINIDUMP_THREAD at 0x12C
        p32(&mut b, 0x128, 1);
        p32(&mut b, 0x12C, 0x1F04);
        p32(&mut b, 0x130, 1);
        p32(&mut b, 0x134, 0x20);
        p64(&mut b, 0x13C, 0xA1_2345_6000);
        p64(&mut b, 0x144, 0xA1_2340_F000);
        p32(&mut b, 0x14C, 0x40);
        p32(&mut b, 0x150, 0xCB8);
        p32(&mut b, 0x154, 0x4D0);
        p32(&mut b, 0x158, 0x318);
        // MINIDUMP_EXCEPTION_STREAM
        p32(&mut b, 0x15C, 0x1F04);
        p32(&mut b, 0x164, 0xC000_0005);
        p64(&mut b, 0x174, 0x7FF6_1234_1008);
        p32(&mut b, 0x17C, 2);
        p64(&mut b, 0x184, 1);
        p64(&mut b, 0x18C, 0x10);
        p64(&mut b, 0x194, 0xDEAD); // beyond NumberParameters, not reported
        p32(&mut b, 0x1FC, 0x4D0);
        p32(&mut b, 0x200, 0x7E8);
        // MINIDUMP_MEMORY_LIST
        p32(&mut b, 0x204, 1);
        p64(&mut b, 0x208, 0xA1_2340_F000);
        p32(&mut b, 0x210, 0x40);
        p32(&mut b, 0x214, 0xCB8);
        // MINIDUMP_MEMORY64_LIST
        p64(&mut b, 0x218, 2);
        p64(&mut b, 0x220, 0xCF8);
        p64(&mut b, 0x228, 0x7FF6_1234_0000);
        p64(&mut b, 0x230, 0x20);
        p64(&mut b, 0x238, 0x7FF6_1234_1000);
        p64(&mut b, 0x240, 0x10);
        // MINIDUMP_MEMORY_INFO_LIST with one MINIDUMP_MEMORY_INFO at 0x258
        p32(&mut b, 0x248, 16);
        p32(&mut b, 0x24C, 48);
        p64(&mut b, 0x250, 1);
        p64(&mut b, 0x258, 0x7FF6_1234_0000);
        p64(&mut b, 0x260, 0x7FF6_1234_0000);
        p32(&mut b, 0x268, 0x80);
        p64(&mut b, 0x270, 0x1000);
        p32(&mut b, 0x278, 0x1000);
        p32(&mut b, 0x27C, 0x02);
        p32(&mut b, 0x280, 0x0100_0000);
        // MINIDUMP_THREAD_INFO_LIST with one MINIDUMP_THREAD_INFO at 0x294
        p32(&mut b, 0x288, 12);
        p32(&mut b, 0x28C, 64);
        p32(&mut b, 0x290, 1);
        p32(&mut b, 0x294, 0x1F04);
        p32(&mut b, 0x2A0, 0x103);
        p64(&mut b, 0x2A4, 0x01DB_0000_0000_0001);
        p64(&mut b, 0x2B4, 0x1000);
        p64(&mut b, 0x2BC, 0x2000);
        p64(&mut b, 0x2C4, 0x7FF6_1234_1000);
        p64(&mut b, 0x2CC, 0xFF);
        // Empty service-pack MINIDUMP_STRING at 0x2D4 (length 0).
        // Module name "C:\a.exe" as a MINIDUMP_STRING.
        p32(&mut b, 0x2E0, 16);
        for (index, unit) in "C:\\a.exe".encode_utf16().enumerate() {
            p16(&mut b, 0x2E4 + 2 * index, unit);
        }
        // RSDS CodeView record, 0x1E bytes.
        put(&mut b, 0x2F8, b"RSDS");
        let guid: Vec<u8> = (0..16).map(|index| index * 0x11).collect();
        put(&mut b, 0x2FC, &guid);
        p32(&mut b, 0x30C, 3);
        put(&mut b, 0x310, b"a.pdb\0");
        // Thread CONTEXT (x64).
        p32(&mut b, 0x318 + 0x30, 0x0010_001F);
        p16(&mut b, 0x318 + 0x38, 0x33);
        p16(&mut b, 0x318 + 0x42, 0x2B);
        p32(&mut b, 0x318 + 0x44, 0x246);
        p64(&mut b, 0x318 + 0x78, 0x1111);
        p64(&mut b, 0x318 + 0x80, 0x2222);
        p64(&mut b, 0x318 + 0x98, 0xA1_2340_F010);
        p64(&mut b, 0x318 + 0xF0, 0xF0F0);
        p64(&mut b, 0x318 + 0xF8, 0x7FF6_1234_1000);
        // Exception CONTEXT (x64): the faulting store with rax = 0x10.
        p32(&mut b, 0x7E8 + 0x30, 0x0010_001F);
        p64(&mut b, 0x7E8 + 0x78, 0x10);
        p64(&mut b, 0x7E8 + 0x80, 0xA1_2340_F020);
        p64(&mut b, 0x7E8 + 0x88, 0x41);
        p64(&mut b, 0x7E8 + 0xF8, 0x7FF6_1234_1008);
        // Captured bytes.
        for index in 0..0x40 {
            b[0xCB8 + index] = index as u8;
        }
        for index in 0..0x20 {
            b[0xCF8 + index] = 0xA0 + index as u8;
        }
        for index in 0..0x10 {
            b[0xD18 + index] = 0xC0 + index as u8;
        }
        b
    }

    #[test]
    fn hand_assembled_dump_reads_every_field() {
        let bytes = golden();
        let image = open(&bytes).unwrap();
        assert_eq!(
            *image.header(),
            Header {
                version: 0xA793,
                implementation_version: 0x1234,
                stream_count: 8,
                directory_offset: 0x20,
                checksum: 0,
                timestamp: 0x5F5E_1000,
                flags: 2,
            }
        );
        let types: Vec<u32> = image.streams().iter().map(|s| s.stream_type).collect();
        assert_eq!(types, [7, 4, 3, 6, 5, 9, 16, 17]);
        assert_eq!(
            image.streams()[1].span,
            Span {
                offset: 0xB8,
                len: 0x70
            }
        );
        assert_eq!(
            image.system(),
            Some(&SystemInfo {
                architecture: Architecture::X64,
                processor_architecture: 9,
                processor_level: 6,
                processor_revision: 0x5507,
                processors: 8,
                product_type: 1,
                major_version: 10,
                minor_version: 0,
                build_number: 26100,
                platform_id: 2,
                csd_version: Some(String::new()),
                suite_mask: 0x100,
                cpu: [
                    0x6874_7541,
                    0x6974_6E65,
                    0x444D_4163,
                    0x00A2_0F12,
                    0x178B_FBFF,
                    0
                ],
            })
        );
        assert_eq!(
            image.modules(),
            [Module {
                base: 0x7FF6_1234_0000,
                size: 0x5000,
                checksum: 0x0001_2345,
                timestamp: 0x6000_0000,
                name: "C:\\a.exe".into(),
                version: Some(FixedFileInfo {
                    struct_version: 0x0001_0000,
                    file_version: 0x000A_0000_65F4_0001,
                    product_version: 0x000A_0000_65F4_0001,
                    flags_mask: 0x3F,
                    flags: 0,
                    os: 0x0004_0004,
                    file_type: 1,
                    file_subtype: 0,
                    date: 0,
                }),
                codeview: Some(CodeView::Pdb70 {
                    guid: "33221100-5544-7766-8899-aabbccddeeff".into(),
                    age: 3,
                    pdb_name: "a.pdb".into(),
                    span: Span {
                        offset: 0x2F8,
                        len: 0x1E
                    },
                }),
                misc_record: None,
            }]
        );
        let [thread] = image.threads() else {
            panic!("one thread")
        };
        assert_eq!(
            (thread.id, thread.suspend_count, thread.priority_class),
            (0x1F04, 1, 0x20)
        );
        assert_eq!(thread.teb, 0xA1_2345_6000);
        assert_eq!(
            thread.stack,
            MemoryDescriptor {
                start: 0xA1_2340_F000,
                span: Span {
                    offset: 0xCB8,
                    len: 0x40
                }
            }
        );
        let context = thread.context.as_ref().unwrap();
        assert_eq!(
            context.span,
            Span {
                offset: 0x318,
                len: 0x4D0
            }
        );
        let Some(Registers::X64(registers)) = &context.registers else {
            panic!("x64 registers")
        };
        assert_eq!(registers.context_flags, 0x0010_001F);
        assert_eq!(
            (registers.cs, registers.ss, registers.eflags),
            (0x33, 0x2B, 0x246)
        );
        assert_eq!(
            (registers.rax, registers.rcx, registers.rdx),
            (0x1111, 0x2222, 0)
        );
        assert_eq!((registers.rsp, registers.r15), (0xA1_2340_F010, 0xF0F0));
        assert_eq!(registers.rip, 0x7FF6_1234_1000);
        assert_eq!(registers.gpr(4), Some(0xA1_2340_F010));
        assert_eq!(registers.gpr(15), Some(0xF0F0));
        assert_eq!(registers.gpr(16), None);

        let exception = image.exception().unwrap();
        assert_eq!(
            (exception.thread_id, exception.code, exception.flags),
            (0x1F04, 0xC000_0005, 0)
        );
        assert_eq!((exception.record, exception.address), (0, 0x7FF6_1234_1008));
        assert_eq!(exception.parameters, [1, 0x10]);
        let context = exception.context.as_ref().unwrap();
        assert_eq!(context.span.offset, 0x7E8);
        let Some(Registers::X64(registers)) = &context.registers else {
            panic!("x64 registers")
        };
        assert_eq!(
            (registers.rax, registers.rcx, registers.rdx, registers.rip),
            (0x10, 0xA1_2340_F020, 0x41, 0x7FF6_1234_1008)
        );

        assert_eq!(
            image.regions(),
            [
                Region {
                    start: 0xA1_2340_F000,
                    span: Span {
                        offset: 0xCB8,
                        len: 0x40
                    },
                    source: RegionSource::MemoryList,
                    index: 0
                },
                Region {
                    start: 0x7FF6_1234_0000,
                    span: Span {
                        offset: 0xCF8,
                        len: 0x20
                    },
                    source: RegionSource::Memory64List,
                    index: 0
                },
                Region {
                    start: 0x7FF6_1234_1000,
                    span: Span {
                        offset: 0xD18,
                        len: 0x10
                    },
                    source: RegionSource::Memory64List,
                    index: 1
                },
            ]
        );
        assert_eq!(
            image.memory_info(),
            [MemoryInfo {
                base: 0x7FF6_1234_0000,
                allocation_base: 0x7FF6_1234_0000,
                allocation_protect: 0x80,
                size: 0x1000,
                state: MEM_COMMIT,
                protect: 0x02,
                kind: MEM_IMAGE,
            }]
        );
        assert_eq!(
            image.thread_info(),
            [ThreadInfo {
                thread_id: 0x1F04,
                dump_flags: 0,
                dump_error: 0,
                exit_status: 0x103,
                create_time: 0x01DB_0000_0000_0001,
                exit_time: 0,
                kernel_time: 0x1000,
                user_time: 0x2000,
                start_address: 0x7FF6_1234_1000,
                affinity: 0xFF,
            }]
        );
        assert_eq!(image.diagnostics(), []);

        // Memory reads borrow the input.
        assert_eq!(
            image.read(0x7FF6_1234_1008, 8),
            Some(&[0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF][..])
        );
        assert_eq!(image.read(0x7FF6_1234_100C, 8), None);
        assert_eq!(image.read(0xA1_2340_F03E, 2), Some(&[0x3E, 0x3F][..]));
        let mut out = [0u8; 8];
        assert_eq!(image.read_into(0x7FF6_1234_001C, &mut out), 4);
        assert_eq!(out[..4], [0xBC, 0xBD, 0xBE, 0xBF]);
        assert_eq!(image.read_into(0x7FF6_1234_0020, &mut out), 0);
        assert_eq!(
            image.module_at(0x7FF6_1234_4FFF).map(|m| m.base),
            Some(0x7FF6_1234_0000)
        );
        assert!(image.module_at(0x7FF6_1234_5000).is_none());
        assert!(image.module_at(0x7FF6_1233_FFFF).is_none());
        assert_eq!(
            image
                .memory_info_at(0x7FF6_1234_0FFF)
                .and_then(MemoryInfo::permissions),
            Some(Permissions {
                read: true,
                ..Permissions::default()
            })
        );
        assert!(image.memory_info_at(0x7FF6_1234_1000).is_none());
        assert_eq!(image.thread(0x1F04).map(|t| t.teb), Some(0xA1_2345_6000));
    }

    #[test]
    fn every_proper_prefix_of_the_golden_is_rejected() {
        let bytes = golden();
        for len in 0..bytes.len() {
            assert!(open(&bytes[..len]).is_err(), "prefix of {len} bytes read");
        }
    }

    #[test]
    fn report_json_writes_addresses_as_hex() {
        let bytes = golden();
        let image = open(&bytes).unwrap();
        let json = serde_json::to_value(&image).unwrap();
        assert_eq!(json["modules"][0]["base"], "0x7ff612340000");
        assert_eq!(json["modules"][0]["codeview"]["format"], "pdb70");
        assert_eq!(json["threads"][0]["context"]["registers"]["arch"], "x64");
        assert_eq!(
            json["threads"][0]["context"]["registers"]["rip"],
            "0x7ff612341000"
        );
        assert_eq!(json["exception"]["parameters"][1], "0x10");
        assert_eq!(json["regions"][1]["source"], "memory64_list");
        assert!(json.get("data").is_none());
        // FILETIMEs and packed versions pass 2^53 too.
        assert_eq!(json["thread_info"][0]["create_time"], "0x1db000000000001");
        assert_eq!(json["thread_info"][0]["user_time"], "0x2000");
        let version = &json["modules"][0]["version"];
        assert_eq!(version["file_version"], "0xa000065f40001");
        assert_eq!(version["product_version"], "0xa000065f40001");
        assert_eq!(version["date"], "0x0");
    }

    const GUID: [u8; 16] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD,
        0xEF,
    ];
    const EXE_BASE: u64 = 0x1_4000_0000;
    const NTDLL_BASE: u64 = 0x7FFA_1000_0000;

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|index| (index as u8).wrapping_mul(7).wrapping_add(seed))
            .collect()
    }

    fn gprs(rax: u64, rsp: u64) -> [u64; 16] {
        let mut gprs = [0; 16];
        gprs[0] = rax;
        gprs[4] = rsp;
        for (index, value) in gprs.iter_mut().enumerate().skip(8) {
            *value = 0x1000 + index as u64;
        }
        gprs
    }

    /// Two modules, a Memory64 list, a memory info list, two threads with
    /// x64 contexts, thread info and an access-violation exception.
    fn sample() -> DumpBuilder {
        DumpBuilder {
            system: Some(System::with_architecture(test_writer::PROCESSOR_AMD64)),
            modules: vec![
                ModuleSpec {
                    base: EXE_BASE,
                    size: 0x3000,
                    checksum: 0xABCD,
                    timestamp: 0x6500_0000,
                    name: "C:\\work\\sample.exe".into(),
                    file_version: Some(0x0001_0002_0003_0004),
                    codeview: Some(rsds(GUID, 2, "C:\\build\\sample.pdb")),
                },
                ModuleSpec {
                    base: NTDLL_BASE,
                    size: 0x2000,
                    checksum: 0x1_F00D,
                    timestamp: 0x6600_0000,
                    name: "C:\\Windows\\System32\\ntdll.dll".into(),
                    file_version: None,
                    codeview: Some(nb10(0x1234_5678, 5, "ntdll.pdb")),
                },
            ],
            threads: vec![
                ThreadSpec {
                    id: 100,
                    suspend_count: 0,
                    teb: 0x3000_0000,
                    stack: Some((0x5000_0F00, pattern(0x100, 9))),
                    context: Some(x64_context(
                        gprs(0x10, 0x5000_0F80),
                        EXE_BASE + 0x1010,
                        0x10246,
                    )),
                },
                ThreadSpec {
                    id: 104,
                    suspend_count: 1,
                    teb: 0x3000_2000,
                    stack: None,
                    context: Some(x64_context(gprs(0, 0x5100_0000), NTDLL_BASE + 0x40, 0x202)),
                },
            ],
            thread_info: vec![
                ThreadInfoSpec {
                    id: 100,
                    exit_status: 0x103,
                    start_address: EXE_BASE + 0x1000,
                },
                ThreadInfoSpec {
                    id: 104,
                    exit_status: 0x103,
                    start_address: NTDLL_BASE + 0x10,
                },
            ],
            exception: Some(ExceptionSpec {
                thread_id: 100,
                code: 0xC000_0005,
                flags: 0,
                address: EXE_BASE + 0x1010,
                parameters: vec![1, 0x10],
                context: Some(x64_context(
                    gprs(0x10, 0x5000_0F80),
                    EXE_BASE + 0x1010,
                    0x10246,
                )),
            }),
            memory64: vec![
                (EXE_BASE, pattern(0x1000, 1)),
                (EXE_BASE + 0x1000, pattern(0x2000, 2)),
                (NTDLL_BASE, pattern(0x800, 3)),
            ],
            memory_info: vec![
                MemoryInfoSpec {
                    base: EXE_BASE,
                    allocation_base: EXE_BASE,
                    allocation_protect: 0x80,
                    size: 0x1000,
                    state: MEM_COMMIT,
                    protect: 0x02,
                    kind: MEM_IMAGE,
                },
                MemoryInfoSpec {
                    base: EXE_BASE + 0x1000,
                    allocation_base: EXE_BASE,
                    allocation_protect: 0x80,
                    size: 0x2000,
                    state: MEM_COMMIT,
                    protect: 0x20,
                    kind: MEM_IMAGE,
                },
                MemoryInfoSpec {
                    base: EXE_BASE + 0x3000,
                    allocation_base: 0,
                    allocation_protect: 0,
                    size: 0x1000,
                    state: MEM_FREE,
                    protect: 0x01,
                    kind: 0,
                },
                MemoryInfoSpec {
                    base: 0x2000_0000,
                    allocation_base: 0x2000_0000,
                    allocation_protect: 0x40,
                    size: 0x1000,
                    state: MEM_COMMIT,
                    protect: 0x140,
                    kind: MEM_PRIVATE,
                },
            ],
            ..DumpBuilder::default()
        }
    }

    #[test]
    fn writer_offsets_match_the_published_structures() {
        let dump = sample().build();
        let b = &dump.bytes;
        let le32 = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        let le64 = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        assert_eq!(&b[..4], b"MDMP");
        assert_eq!(le32(4) & 0xFFFF, 0xA793);
        assert_eq!(le32(8) as usize, dump.layout.streams.len());
        let (modules, len) = dump.layout.stream(test_writer::MODULE_LIST);
        assert_eq!(len, 4 + 2 * 108);
        assert_eq!(le32(modules), 2);
        // The second MINIDUMP_MODULE starts 108 bytes after the first.
        assert_eq!(le64(modules + 4 + 108), NTDLL_BASE);
        assert_eq!(le32(modules + 4 + 108 + 8), 0x2000);
        let name = le32(modules + 4 + 20) as usize;
        assert_eq!(le32(name) as usize, 2 * "C:\\work\\sample.exe".len());
        let cv = le32(modules + 4 + 80) as usize;
        assert_eq!(&b[cv..cv + 4], b"RSDS");
        assert_eq!(
            le32(modules + 4 + 76) as usize,
            24 + "C:\\build\\sample.pdb".len() + 1
        );
        let (threads, _) = dump.layout.stream(test_writer::THREAD_LIST);
        let context = le32(threads + 4 + 44) as usize;
        assert_eq!(le32(threads + 4 + 40), 0x4D0);
        assert_eq!(le64(context + 0xF8), EXE_BASE + 0x1010);
        assert_eq!(le64(context + 0x78), 0x10);
        let (memory64, _) = dump.layout.stream(test_writer::MEMORY64_LIST);
        assert_eq!(le64(memory64), 3);
        assert_eq!(le64(memory64 + 8) as usize, dump.layout.memory64[0]);
        assert_eq!(le64(memory64 + 16 + 16 + 8), 0x2000);
        let (exception, len) = dump.layout.stream(test_writer::EXCEPTION);
        assert_eq!(len, 168);
        assert_eq!(le32(exception + 8), 0xC000_0005);
        assert_eq!(le64(exception + 24), EXE_BASE + 0x1010);
    }

    #[test]
    fn writer_dump_returns_exact_modules_regions_and_bytes() {
        let builder = sample();
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        let layout = &dump.layout;
        assert_eq!(image.diagnostics(), []);
        assert_eq!(
            image.modules(),
            [
                Module {
                    base: EXE_BASE,
                    size: 0x3000,
                    checksum: 0xABCD,
                    timestamp: 0x6500_0000,
                    name: "C:\\work\\sample.exe".into(),
                    version: Some(FixedFileInfo {
                        struct_version: 0x1_0000,
                        file_version: 0x0001_0002_0003_0004,
                        product_version: 0x0001_0002_0003_0004,
                        flags_mask: 0x3F,
                        flags: 0,
                        os: 0x4_0004,
                        file_type: 1,
                        file_subtype: 0,
                        date: 0,
                    }),
                    codeview: Some(CodeView::Pdb70 {
                        guid: "76543210-ba98-fedc-0123-456789abcdef".into(),
                        age: 2,
                        pdb_name: "C:\\build\\sample.pdb".into(),
                        span: Span {
                            offset: layout.codeview[0].unwrap(),
                            len: 44
                        },
                    }),
                    misc_record: None,
                },
                Module {
                    base: NTDLL_BASE,
                    size: 0x2000,
                    checksum: 0x1_F00D,
                    timestamp: 0x6600_0000,
                    name: "C:\\Windows\\System32\\ntdll.dll".into(),
                    version: None,
                    codeview: Some(CodeView::Pdb20 {
                        signature: 0x1234_5678,
                        age: 5,
                        pdb_name: "ntdll.pdb".into(),
                        span: Span {
                            offset: layout.codeview[1].unwrap(),
                            len: 26
                        },
                    }),
                    misc_record: None,
                },
            ]
        );
        let starts: Vec<(u64, usize, RegionSource)> = image
            .regions()
            .iter()
            .map(|region| (region.start, region.span.len, region.source))
            .collect();
        assert_eq!(
            starts,
            [
                (EXE_BASE, 0x1000, RegionSource::Memory64List),
                (EXE_BASE + 0x1000, 0x2000, RegionSource::Memory64List),
                (NTDLL_BASE, 0x800, RegionSource::Memory64List),
            ]
        );
        for (region, (start, data)) in image.regions().iter().zip(&builder.memory64) {
            assert_eq!(region.start, *start);
            assert_eq!(image.region_bytes(region), data.as_slice());
        }
        assert_eq!(image.regions()[0].span.offset, layout.memory64[0]);
        // A read that spans the two touching ranges.
        let mut out = vec![0u8; 0x20];
        assert_eq!(image.read_into(EXE_BASE + 0xFF0, &mut out), 0x20);
        assert_eq!(out[..0x10], builder.memory64[0].1[0xFF0..]);
        assert_eq!(out[0x10..], builder.memory64[1].1[..0x10]);
        assert_eq!(image.read(EXE_BASE + 0xFF0, 0x20), None);
        // The read stops at the end of the captured bytes.
        let mut out = vec![0u8; 0x100];
        assert_eq!(image.read_into(EXE_BASE + 0x2F80, &mut out), 0x80);
        assert_eq!(image.read_into(EXE_BASE + 0x3000, &mut out), 0);
        assert_eq!(image.module_at(NTDLL_BASE + 0x40).unwrap().base, NTDLL_BASE);
        assert!(image.module_at(EXE_BASE + 0x3000).is_none());

        let threads = image.threads();
        assert_eq!(threads.len(), 2);
        assert_eq!(
            threads[0].stack,
            MemoryDescriptor {
                start: 0x5000_0F00,
                span: Span {
                    offset: layout.thread_stacks[0].unwrap(),
                    len: 0x100
                }
            }
        );
        assert_eq!(
            image.span_bytes(threads[0].stack.span),
            pattern(0x100, 9).as_slice()
        );
        assert_eq!(threads[1].stack.span.len, 0);
        for (thread, (id, rip, rsp)) in threads.iter().zip([
            (100, EXE_BASE + 0x1010, 0x5000_0F80),
            (104, NTDLL_BASE + 0x40, 0x5100_0000),
        ]) {
            assert_eq!(thread.id, id);
            let context = thread.context.as_ref().unwrap();
            assert_eq!(image.context_bytes(context).len(), 0x4D0);
            let Some(Registers::X64(registers)) = context.registers else {
                panic!("x64 context")
            };
            assert_eq!((registers.rip, registers.rsp), (rip, rsp));
            assert_eq!(registers.r8, 0x1008);
            assert_eq!(registers.context_flags & CONTEXT_AMD64, CONTEXT_AMD64);
        }
        assert_eq!(
            image
                .thread_info()
                .iter()
                .map(|t| t.thread_id)
                .collect::<Vec<_>>(),
            [100, 104]
        );
        let exception = image.exception().unwrap();
        assert_eq!(exception.thread_id, 100);
        assert_eq!(exception.address, EXE_BASE + 0x1010);
        assert_eq!(exception.parameters, [1, 0x10]);
        let Some(Registers::X64(registers)) = exception.context.as_ref().unwrap().registers else {
            panic!("x64 context")
        };
        assert_eq!(registers.rax, 0x10);

        assert_eq!(image.memory_info().len(), 4);
        assert_eq!(image.memory_info()[0].base, 0x2000_0000);
        assert_eq!(
            image
                .memory_info_at(0x2000_0010)
                .and_then(MemoryInfo::permissions),
            Some(Permissions {
                read: true,
                write: true,
                execute: true,
                guard: true
            })
        );
        assert_eq!(
            image
                .memory_info_at(EXE_BASE + 0x1800)
                .and_then(MemoryInfo::permissions),
            Some(Permissions {
                read: true,
                execute: true,
                ..Permissions::default()
            })
        );
        assert_eq!(
            image
                .memory_info_at(EXE_BASE + 0x3000)
                .unwrap()
                .permissions(),
            None
        );
    }

    #[test]
    fn padded_list_counts_read_the_same() {
        let mut builder = sample();
        builder.memory = vec![(0x6000_0000, pattern(0x40, 4))];
        let plain = builder.build();
        builder.pad_list_counts = true;
        let padded = builder.build();
        for stream in [
            test_writer::THREAD_LIST,
            test_writer::MODULE_LIST,
            test_writer::MEMORY_LIST,
        ] {
            assert_eq!(
                plain.layout.stream(stream).1 + 4,
                padded.layout.stream(stream).1
            );
        }
        let (plain, padded) = (open(&plain.bytes).unwrap(), open(&padded.bytes).unwrap());
        let names = |image: &MemoryImage| -> Vec<String> {
            image.modules().iter().map(|m| m.name.clone()).collect()
        };
        assert_eq!(names(&plain), names(&padded));
        assert_eq!(plain.threads().len(), padded.threads().len());
        let bytes = |image: &MemoryImage| -> Vec<Vec<u8>> {
            image
                .regions()
                .iter()
                .map(|r| image.region_bytes(r).to_vec())
                .collect()
        };
        assert_eq!(bytes(&plain), bytes(&padded));
        assert_eq!(padded.regions().len(), 4);
    }

    #[test]
    fn overlapping_captured_ranges_are_rejected() {
        let mut builder = sample();
        builder.memory64[1].0 = EXE_BASE + 0xFFF;
        let error = open(&builder.build().bytes).unwrap_err();
        assert!(
            matches!(
                error,
                MinidumpError::Overlap {
                    what: Structure::Memory,
                    first: VaRange { start: EXE_BASE, end },
                    second: VaRange { start, .. },
                } if end == EXE_BASE + 0x1000 && start == EXE_BASE + 0xFFF
            ),
            "{error}"
        );

        // A memory list range inside a Memory64 range, with other bytes.
        let mut builder = sample();
        builder.memory = vec![(EXE_BASE + 0x10, pattern(0x10, 0x55))];
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::Overlap {
                what: Structure::Memory,
                ..
            })
        ));

        // The same range twice in the Memory64 list.
        let mut builder = sample();
        builder.memory64.push(builder.memory64[0].clone());
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::Overlap { .. })
        ));
    }

    #[test]
    fn a_range_both_lists_hold_with_equal_bytes_is_kept_once() {
        let mut builder = sample();
        builder.memory = vec![(NTDLL_BASE, pattern(0x800, 3))];
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        assert_eq!(image.regions().len(), 3);
        let region = image.region_at(NTDLL_BASE).unwrap();
        assert_eq!(region.source, RegionSource::Memory64List);
        assert_eq!(region.span.offset, dump.layout.memory64[2]);
        assert_eq!(
            image.diagnostics(),
            [Diagnostic::DuplicateRegion {
                start: NTDLL_BASE,
                len: 0x800
            }]
        );
        // Different bytes at the same place are an overlap.
        builder.memory = vec![(NTDLL_BASE, pattern(0x800, 4))];
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::Overlap { .. })
        ));
    }

    #[test]
    fn a_range_one_list_holds_twice_is_an_overlap_despite_a_memory64_copy() {
        let ntdll = VaRange {
            start: NTDLL_BASE,
            end: NTDLL_BASE + 0x800,
        };
        let is_ntdll_overlap = |result: Result<MemoryImage<'_>, MinidumpError>| {
            matches!(
                result,
                Err(MinidumpError::Overlap {
                    what: Structure::Memory,
                    first,
                    second,
                }) if first == ntdll && second == ntdll
            )
        };
        // The memory list holds the Memory64 range, with its bytes, twice or
        // three times. Only the first copy is the tolerated duplicate.
        for copies in [2, 3] {
            let mut builder = sample();
            builder.memory = vec![(NTDLL_BASE, pattern(0x800, 3)); copies];
            assert!(is_ntdll_overlap(open(&builder.build().bytes)), "{copies}");
        }

        // Every descriptor points at one shared copy of the bytes. Absorbing
        // each would cost a full comparison per descriptor.
        let mut builder = sample();
        builder.memory = vec![(NTDLL_BASE, pattern(0x800, 3)); 64];
        let mut dump = builder.build();
        let (memory, _) = dump.layout.stream(test_writer::MEMORY_LIST);
        let shared = dump.layout.memory[0] as u32;
        for index in 0..64 {
            set_u32(&mut dump.bytes, memory + 4 + 16 * index + 12, shared);
        }
        assert!(is_ntdll_overlap(open(&dump.bytes)));
        // One of those descriptors alone is the tolerated duplicate.
        set_u32(&mut dump.bytes, memory, 1);
        let entry = dump.layout.directory_entry(test_writer::MEMORY_LIST);
        set_u32(&mut dump.bytes, entry + 4, 4 + 16);
        let image = open(&dump.bytes).unwrap();
        assert_eq!(image.regions().len(), 3);
        assert_eq!(
            image.diagnostics(),
            [Diagnostic::DuplicateRegion {
                start: NTDLL_BASE,
                len: 0x800
            }]
        );
        check_invariants(&dump.bytes, &image);
    }

    #[test]
    fn overlapping_modules_and_memory_info_are_rejected() {
        let mut builder = sample();
        builder.modules[1].base = EXE_BASE + 0x2FFF;
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::Overlap {
                what: Structure::Module,
                ..
            })
        ));
        // Modules that only touch are fine, and an empty module never overlaps.
        builder.modules[1].base = EXE_BASE + 0x3000;
        builder.modules.push(ModuleSpec {
            base: EXE_BASE + 0x100,
            size: 0,
            name: "empty".into(),
            ..ModuleSpec::default()
        });
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        assert_eq!(image.module_at(EXE_BASE + 0x100).unwrap().base, EXE_BASE);
        assert_eq!(
            image.module_at(EXE_BASE + 0x3000).unwrap().name,
            "C:\\Windows\\System32\\ntdll.dll"
        );

        let mut builder = sample();
        builder.memory_info[1].size = 0x2001;
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::Overlap {
                what: Structure::MemoryInfo,
                ..
            })
        ));
    }

    /// Patch one u32 in a sample dump and read it.
    fn patched(at: impl Fn(&test_writer::Layout) -> usize, value: u32) -> MinidumpError {
        let mut dump = sample().build();
        let offset = at(&dump.layout);
        set_u32(&mut dump.bytes, offset, value);
        open(&dump.bytes).expect_err("patched dump was rejected")
    }

    fn out_of_bounds(error: &MinidumpError) -> Option<Structure> {
        match error {
            MinidumpError::OutOfBounds {
                what,
                offset,
                size,
                file_len,
            } => {
                assert!(
                    offset.checked_add(*size).is_none_or(|end| end > *file_len),
                    "{error}"
                );
                Some(*what)
            }
            _ => None,
        }
    }

    /// Where to patch a u32 in a writer dump.
    type PatchAt = Box<dyn Fn(&test_writer::Layout) -> usize>;

    #[test]
    fn rvas_outside_the_file_are_rejected() {
        let len = sample().build().bytes.len() as u32;
        let module = |l: &test_writer::Layout| l.stream(test_writer::MODULE_LIST).0 + 4;
        let thread = |l: &test_writer::Layout| l.stream(test_writer::THREAD_LIST).0 + 4;
        let cases: [(PatchAt, u32, Structure); 9] = [
            (Box::new(|_| 12), len - 4, Structure::Directory),
            (
                Box::new(|l| l.directory_entry(test_writer::MODULE_LIST) + 8),
                len - 8,
                Structure::Stream { stream_type: 4 },
            ),
            (
                Box::new(|l| l.directory_entry(test_writer::THREAD_INFO_LIST) + 4),
                len,
                Structure::Stream { stream_type: 17 },
            ),
            (
                Box::new(move |l| module(l) + 20),
                len - 2,
                Structure::ModuleName,
            ),
            (
                Box::new(move |l| module(l) + 80),
                len - 4,
                Structure::CodeView,
            ),
            (
                Box::new(move |l| module(l) + 88),
                len,
                Structure::MiscRecord,
            ),
            (
                Box::new(move |l| thread(l) + 36),
                len,
                Structure::ThreadStack,
            ),
            (
                Box::new(move |l| thread(l) + 44),
                len - 0x100,
                Structure::ThreadContext,
            ),
            (
                Box::new(|l| l.stream(test_writer::EXCEPTION).0 + 164),
                u32::MAX,
                Structure::ExceptionContext,
            ),
        ];
        for (at, value, what) in cases {
            let mut dump = sample().build();
            let offset = at(&dump.layout);
            // A misc record needs a size for its RVA to matter.
            if what == Structure::MiscRecord {
                set_u32(&mut dump.bytes, offset - 4, 1);
            }
            set_u32(&mut dump.bytes, offset, value);
            let error = open(&dump.bytes).expect_err("rejected");
            assert_eq!(out_of_bounds(&error), Some(what), "{error}");
        }

        // The Memory64 data runs past the end of the file.
        let mut dump = sample().build();
        let (memory64, _) = dump.layout.stream(test_writer::MEMORY64_LIST);
        set_u64(
            &mut dump.bytes,
            memory64 + 8,
            dump.layout.memory64[0] as u64 + 1,
        );
        let error = open(&dump.bytes).unwrap_err();
        assert_eq!(out_of_bounds(&error), Some(Structure::Memory64Data));
        let mut dump = sample().build();
        set_u64(&mut dump.bytes, memory64 + 16 + 8, u64::MAX);
        let error = open(&dump.bytes).unwrap_err();
        assert_eq!(out_of_bounds(&error), Some(Structure::Memory64Data));

        // A memory list descriptor beyond the file.
        let mut builder = sample();
        builder.memory = vec![(0x6000_0000, pattern(0x10, 1))];
        let mut dump = builder.build();
        let (memory, _) = dump.layout.stream(test_writer::MEMORY_LIST);
        set_u32(&mut dump.bytes, memory + 4 + 12, len + 0x1000);
        let error = open(&dump.bytes).unwrap_err();
        assert_eq!(out_of_bounds(&error), Some(Structure::Memory));

        // The service-pack string.
        let mut builder = sample();
        builder.system.as_mut().unwrap().csd_version = Some("Service Pack 1".into());
        let mut dump = builder.build();
        let (system, _) = dump.layout.stream(test_writer::SYSTEM_INFO);
        let total = dump.bytes.len() as u32;
        set_u32(&mut dump.bytes, system + 24, total - 2);
        let error = open(&dump.bytes).unwrap_err();
        assert_eq!(out_of_bounds(&error), Some(Structure::CsdVersion));
    }

    #[test]
    fn oversized_counts_are_rejected_before_allocation() {
        let limit_kind = |error: MinidumpError| match error {
            MinidumpError::LimitExceeded { kind, count, limit } => {
                assert!(count > limit);
                Some(kind)
            }
            _ => None,
        };
        let module_list = |l: &test_writer::Layout| l.stream(test_writer::MODULE_LIST).0;
        let thread_list = |l: &test_writer::Layout| l.stream(test_writer::THREAD_LIST).0;
        let thread_info = |l: &test_writer::Layout| l.stream(test_writer::THREAD_INFO_LIST).0 + 8;
        assert_eq!(
            limit_kind(patched(|_| 8, u32::MAX)),
            Some(LimitKind::Streams)
        );
        assert_eq!(
            limit_kind(patched(module_list, u32::MAX)),
            Some(LimitKind::Modules)
        );
        assert_eq!(
            limit_kind(patched(thread_list, 4097)),
            Some(LimitKind::Threads)
        );
        assert_eq!(
            limit_kind(patched(thread_info, u32::MAX)),
            Some(LimitKind::ThreadInfo)
        );

        let mut dump = sample().build();
        let (memory64, _) = dump.layout.stream(test_writer::MEMORY64_LIST);
        set_u64(&mut dump.bytes, memory64, u64::MAX);
        assert_eq!(
            limit_kind(open(&dump.bytes).unwrap_err()),
            Some(LimitKind::Regions)
        );
        let mut dump = sample().build();
        let (info, _) = dump.layout.stream(test_writer::MEMORY_INFO_LIST);
        set_u64(&mut dump.bytes, info + 8, 1 << 40);
        assert_eq!(
            limit_kind(open(&dump.bytes).unwrap_err()),
            Some(LimitKind::MemoryInfo)
        );

        // Caller budgets, not the file, decide.
        let dump = sample().build();
        let tight = |limits: Limits| read(&dump.bytes, limits, Cancellation::NEVER).unwrap_err();
        let cases = [
            (
                Limits {
                    streams: 6,
                    ..Limits::DEFAULT
                },
                LimitKind::Streams,
            ),
            (
                Limits {
                    modules: 1,
                    ..Limits::DEFAULT
                },
                LimitKind::Modules,
            ),
            (
                Limits {
                    threads: 1,
                    ..Limits::DEFAULT
                },
                LimitKind::Threads,
            ),
            (
                Limits {
                    regions: 2,
                    ..Limits::DEFAULT
                },
                LimitKind::Regions,
            ),
            (
                Limits {
                    memory_info: 3,
                    ..Limits::DEFAULT
                },
                LimitKind::MemoryInfo,
            ),
        ];
        for (limits, kind) in cases {
            assert_eq!(limit_kind(tight(limits)), Some(kind));
        }
        assert!(
            read(
                &dump.bytes,
                Limits {
                    streams: 7,
                    modules: 2,
                    threads: 2,
                    regions: 3,
                    memory_info: 4,
                    ..Limits::DEFAULT
                },
                Cancellation::NEVER
            )
            .is_ok()
        );
        // The memory list and Memory64 list share the region budget.
        let mut builder = sample();
        builder.memory = vec![(0x6000_0000, pattern(0x10, 1))];
        let dump = builder.build();
        let limits = Limits {
            regions: 3,
            ..Limits::DEFAULT
        };
        assert!(matches!(
            read(&dump.bytes, limits, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::Regions,
                count: 4,
                limit: 3
            })
        ));
        // Empty memory list descriptors, which are not kept, count too.
        let mut builder = sample();
        builder.memory = vec![(0x6000_0000, Vec::new()); 2];
        let dump = builder.build();
        assert!(matches!(
            read(&dump.bytes, limits, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::Regions,
                count: 5,
                limit: 3
            })
        ));
        let roomy = Limits {
            regions: 5,
            ..Limits::DEFAULT
        };
        assert_eq!(
            read(&dump.bytes, roomy, Cancellation::NEVER)
                .unwrap()
                .regions()
                .len(),
            3
        );
    }

    #[test]
    fn counts_beyond_their_stream_are_rejected() {
        let size = |error: MinidumpError| match error {
            MinidumpError::StreamSize {
                stream,
                count,
                expected,
                actual,
            } => {
                assert_ne!(expected, actual);
                Some((stream, count))
            }
            _ => None,
        };
        let module_list = |l: &test_writer::Layout| l.stream(test_writer::MODULE_LIST).0;
        assert_eq!(
            size(patched(module_list, 3)),
            Some((StreamKind::ModuleList, 3))
        );
        assert_eq!(
            size(patched(module_list, 1)),
            Some((StreamKind::ModuleList, 1))
        );
        let threads = |l: &test_writer::Layout| l.stream(test_writer::THREAD_LIST).0;
        assert_eq!(size(patched(threads, 4)), Some((StreamKind::ThreadList, 4)));
        let info = |l: &test_writer::Layout| l.stream(test_writer::MEMORY_INFO_LIST).0 + 8;
        assert_eq!(
            size(patched(info, 5)),
            Some((StreamKind::MemoryInfoList, 5))
        );
        let memory64 = |l: &test_writer::Layout| l.stream(test_writer::MEMORY64_LIST).0;
        assert_eq!(
            size(patched(memory64, 2)),
            Some((StreamKind::Memory64List, 2))
        );
        // A stream too short for its own header.
        let exception = |l: &test_writer::Layout| l.directory_entry(test_writer::EXCEPTION) + 4;
        assert_eq!(
            size(patched(exception, 167)),
            Some((StreamKind::Exception, 1))
        );
        let system = |l: &test_writer::Layout| l.directory_entry(test_writer::SYSTEM_INFO) + 4;
        assert_eq!(size(patched(system, 55)), Some((StreamKind::SystemInfo, 1)));
        let modules = |l: &test_writer::Layout| l.directory_entry(test_writer::MODULE_LIST) + 4;
        assert_eq!(size(patched(modules, 3)), Some((StreamKind::ModuleList, 0)));
        // Entry sizes below the structure size.
        let entry = |l: &test_writer::Layout| l.stream(test_writer::MEMORY_INFO_LIST).0 + 4;
        assert!(matches!(
            patched(entry, 47),
            MinidumpError::EntrySize {
                stream: StreamKind::MemoryInfoList,
                entry: 47,
                ..
            }
        ));
        let header = |l: &test_writer::Layout| l.stream(test_writer::THREAD_INFO_LIST).0;
        assert!(matches!(
            patched(header, 8),
            MinidumpError::EntrySize {
                stream: StreamKind::ThreadInfoList,
                header: 8,
                ..
            }
        ));
    }

    #[test]
    fn header_and_directory_errors() {
        let dump = sample().build().bytes;
        assert!(matches!(
            open(b""),
            Err(MinidumpError::HeaderTruncated { len: 0 })
        ));
        assert!(matches!(
            open(b"MD"),
            Err(MinidumpError::HeaderTruncated { len: 2 })
        ));
        assert!(matches!(open(b"MZ"), Err(MinidumpError::BadSignature)));
        assert!(matches!(
            open(&dump[..31]),
            Err(MinidumpError::HeaderTruncated { len: 31 })
        ));
        let mut bad = dump.clone();
        bad[0] = b'P';
        assert!(matches!(open(&bad), Err(MinidumpError::BadSignature)));
        assert!(!is_minidump(&bad) && is_minidump(&dump));
        let mut bad = dump.clone();
        bad[4] = 0x94;
        assert!(matches!(
            open(&bad),
            Err(MinidumpError::UnsupportedVersion { version: 0xA794 })
        ));

        // A second module list.
        let mut builder = sample();
        builder.extra_streams = vec![(test_writer::MODULE_LIST, vec![0, 0, 0, 0])];
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::DuplicateStream {
                stream: StreamKind::ModuleList
            })
        ));
        // Unknown and unused streams are listed or skipped, not decoded.
        builder.extra_streams = vec![(0x4767_0001, b"breakpad".to_vec()), (0, Vec::new())];
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        let other = image
            .streams()
            .iter()
            .find(|s| s.stream_type == 0x4767_0001)
            .unwrap();
        assert_eq!(other.kind, None);
        assert_eq!(image.span_bytes(other.span), b"breakpad");
        assert!(image.streams().iter().all(|s| s.stream_type != 0));
        assert_eq!(image.streams().len(), dump.layout.streams.len() - 1);
    }

    #[test]
    fn address_ranges_must_not_wrap() {
        let mut builder = sample();
        builder.memory64.push((u64::MAX - 0xF, pattern(0x10, 1)));
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::AddressOverflow {
                what: Structure::Memory64Data,
                ..
            })
        ));
        let mut builder = sample();
        builder.modules[1].base = u64::MAX - 0x100;
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::AddressOverflow {
                what: Structure::Module,
                ..
            })
        ));
        let mut builder = sample();
        builder.memory_info[3].base = u64::MAX;
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::AddressOverflow {
                what: Structure::MemoryInfo,
                ..
            })
        ));
        let mut builder = sample();
        builder.threads[0].stack = Some((u64::MAX, vec![0; 2]));
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::AddressOverflow {
                what: Structure::ThreadStack,
                ..
            })
        ));
        // The last byte below 2^64 is a valid range end.
        let mut builder = sample();
        builder.memory64.push((u64::MAX - 0xF, pattern(0xF, 1)));
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        assert_eq!(image.read(u64::MAX - 1, 1).map(<[u8]>::len), Some(1));
        let mut out = [0u8; 4];
        assert_eq!(image.read_into(u64::MAX - 2, &mut out), 2);
    }

    #[test]
    fn strings_are_bounded_and_escaped() {
        let module_name = |l: &test_writer::Layout| l.module_names[0];
        assert!(matches!(
            patched(module_name, 7),
            MinidumpError::OddStringLength {
                what: Structure::ModuleName,
                len: 7,
                ..
            }
        ));
        assert!(matches!(
            patched(module_name, 0x2_0000),
            MinidumpError::LimitExceeded {
                kind: LimitKind::StringBytes,
                count: 0x2_0000,
                ..
            }
        ));
        let mut builder = sample();
        builder.modules[0].name = "bad\u{1b}[31m\u{7}name".into();
        builder.modules[1].codeview = Some(rsds(GUID, 1, "x\ny.pdb"));
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        assert_eq!(image.modules()[0].name, "bad\\u{1b}[31m\\u{7}name");
        let Some(CodeView::Pdb70 { pdb_name, .. }) = &image.modules()[1].codeview else {
            panic!("pdb70")
        };
        assert_eq!(pdb_name, "x\\u{a}y.pdb");

        // An unpaired surrogate becomes U+FFFD.
        let mut dump = sample().build();
        let name = dump.layout.module_names[0];
        dump.bytes[name + 4..name + 6].copy_from_slice(&0xD800u16.to_le_bytes());
        let image = open(&dump.bytes).unwrap();
        assert_eq!(image.modules()[0].name, "\u{FFFD}:\\work\\sample.exe");

        // Many modules sharing one long name are bounded by the text budget.
        let mut builder = sample();
        builder.memory64.clear();
        builder.modules = (0..64)
            .map(|index| ModuleSpec {
                base: 0x1000_0000 + 0x1_0000 * index,
                size: 0x1000,
                name: "n".repeat(1000),
                ..ModuleSpec::default()
            })
            .collect();
        let mut dump = builder.build();
        let shared = dump.layout.module_names[0] as u32;
        let (modules, _) = dump.layout.stream(test_writer::MODULE_LIST);
        for index in 0..64 {
            set_u32(&mut dump.bytes, modules + 4 + 108 * index + 20, shared);
        }
        let limits = Limits {
            text_bytes: 32_000,
            ..Limits::DEFAULT
        };
        assert!(matches!(
            read(&dump.bytes, limits, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::TextBytes,
                ..
            })
        ));
        assert_eq!(open(&dump.bytes).unwrap().modules()[63].name.len(), 1000);
        // A CodeView name over the per-string limit.
        let mut builder = sample();
        builder.modules[0].codeview = Some(rsds(GUID, 1, &"p".repeat(300)));
        let limits = Limits {
            string_bytes: 256,
            ..Limits::DEFAULT
        };
        assert!(matches!(
            read(&builder.build().bytes, limits, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::StringBytes,
                count: 300,
                ..
            })
        ));
    }

    /// `count` modules whose name RVAs all point at the first module's name.
    fn modules_sharing_one_name(count: usize, name: &str) -> Vec<u8> {
        let mut builder = sample();
        builder.memory64.clear();
        builder.modules = (0..count as u64)
            .map(|index| ModuleSpec {
                base: 0x1000_0000 + 0x1_0000 * index,
                size: 0x1000,
                name: if index == 0 {
                    name.to_owned()
                } else {
                    "m".into()
                },
                ..ModuleSpec::default()
            })
            .collect();
        let mut dump = builder.build();
        let shared = dump.layout.module_names[0] as u32;
        let (modules, _) = dump.layout.stream(test_writer::MODULE_LIST);
        for index in 0..count {
            set_u32(&mut dump.bytes, modules + 4 + 108 * index + 20, shared);
        }
        dump.bytes
    }

    #[test]
    fn shared_strings_that_decode_to_nothing_are_charged() {
        // 64 modules share one name of 500 NUL units: it decodes to "", but
        // each module reads and decodes its 1,000 bytes, and pays for them.
        let bytes = modules_sharing_one_name(64, &"\0".repeat(500));
        let limits = Limits {
            text_bytes: 32_000,
            ..Limits::DEFAULT
        };
        assert!(matches!(
            read(&bytes, limits, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::TextBytes,
                count: 33_000,
                limit: 32_000,
            })
        ));
        let image = open(&bytes).unwrap();
        assert_eq!(image.modules().len(), 64);
        assert!(image.modules().iter().all(|module| module.name.is_empty()));
        // One character and then NULs is charged its encoded size too.
        let bytes = modules_sharing_one_name(64, &format!("a{}", "\0".repeat(499)));
        assert!(matches!(
            read(&bytes, limits, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::TextBytes,
                ..
            })
        ));
        assert_eq!(open(&bytes).unwrap().modules()[63].name, "a");

        // The review's shape: 4,096 modules sharing one 65,536-byte all-NUL
        // name, 256 MiB of decoding before the fix. The default 16 MiB budget
        // now stops the read at the 257th module.
        let bytes = modules_sharing_one_name(4096, &"\0".repeat(32_768));
        assert!(matches!(
            open(&bytes),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::TextBytes,
                count,
                limit,
            }) if count == 257 * 65_536 && limit == 16 * MIB as u64
        ));

        // A string that decodes to more UTF-8 than it encodes is charged its
        // decoded size: 1,000 bytes of U+0001 become 2,500 bytes of `\u{1}`.
        let bytes = modules_sharing_one_name(8, &"\u{1}".repeat(500));
        let image = open(&bytes).unwrap();
        assert_eq!(image.modules()[0].name, "\\u{1}".repeat(500));
        let decoded = Limits {
            text_bytes: 8 * 2_500 - 1,
            ..Limits::DEFAULT
        };
        assert!(matches!(
            read(&bytes, decoded, Cancellation::NEVER),
            Err(MinidumpError::LimitExceeded {
                kind: LimitKind::TextBytes,
                ..
            })
        ));
        assert!(
            read(
                &bytes,
                Limits {
                    text_bytes: 8 * 2_500,
                    ..Limits::DEFAULT
                },
                Cancellation::NEVER
            )
            .is_ok()
        );
    }

    #[test]
    fn undecodable_detail_is_kept_with_diagnostics() {
        // No system info: contexts stay raw.
        let mut builder = sample();
        builder.system = None;
        let image_bytes = builder.build().bytes;
        let image = open(&image_bytes).unwrap();
        assert!(image.system().is_none());
        assert!(image.threads().iter().all(|t| {
            t.context
                .as_ref()
                .is_some_and(|c| c.registers.is_none() && c.span.len == 0x4D0)
        }));
        assert_eq!(
            image.diagnostics(),
            [
                Diagnostic::ContextUndecoded {
                    thread_id: 100,
                    exception: false,
                    len: 0x4D0,
                    reason: ContextIssue::NoSystemInfo
                },
                Diagnostic::ContextUndecoded {
                    thread_id: 104,
                    exception: false,
                    len: 0x4D0,
                    reason: ContextIssue::NoSystemInfo
                },
                Diagnostic::ContextUndecoded {
                    thread_id: 100,
                    exception: true,
                    len: 0x4D0,
                    reason: ContextIssue::NoSystemInfo
                },
            ]
        );

        // A short context, an ARM64 system, odd CodeView records, an empty
        // range, a duplicate thread id, and an exception on an unlisted thread.
        let mut builder = sample();
        builder.threads[0].context = Some(vec![0; 0x100]);
        builder.threads[1].id = 100;
        builder.exception.as_mut().unwrap().thread_id = 7;
        builder.modules[0].codeview = Some(b"XYZWsomething".to_vec());
        builder.modules[1].codeview = Some(b"RSDS\x01\x02".to_vec());
        builder.memory64.push((0x9000_0000, Vec::new()));
        builder.memory_info.push(MemoryInfoSpec {
            base: 0x9000_0000,
            size: 0,
            ..MemoryInfoSpec::default()
        });
        let dump = builder.build();
        let image = open(&dump.bytes).unwrap();
        assert!(
            image.threads()[0]
                .context
                .as_ref()
                .unwrap()
                .registers
                .is_none()
        );
        assert_eq!(
            image.modules()[0].codeview,
            Some(CodeView::Other {
                signature: u32::from_le_bytes(*b"XYZW"),
                span: Span {
                    offset: dump.layout.codeview[0].unwrap(),
                    len: 13
                }
            })
        );
        assert!(matches!(
            image.modules()[1].codeview,
            Some(CodeView::Other { .. })
        ));
        assert_eq!(image.regions().len(), 3);
        assert_eq!(image.memory_info().len(), 4);
        assert_eq!(
            image.diagnostics(),
            [
                Diagnostic::CodeViewUnrecognized {
                    module: 0,
                    signature: u32::from_le_bytes(*b"XYZW")
                },
                Diagnostic::CodeViewTruncated { module: 1, len: 6 },
                Diagnostic::ContextUndecoded {
                    thread_id: 100,
                    exception: false,
                    len: 0x100,
                    reason: ContextIssue::TooSmall
                },
                Diagnostic::EmptyRegion {
                    source: RegionSource::Memory64List,
                    index: 3,
                    start: 0x9000_0000
                },
                Diagnostic::EmptyMemoryInfo {
                    index: 4,
                    base: 0x9000_0000
                },
                Diagnostic::DuplicateThreadId { thread_id: 100 },
                Diagnostic::ExceptionThreadNotListed { thread_id: 7 },
            ]
        );

        let mut builder = sample();
        builder.system = Some(System::with_architecture(test_writer::PROCESSOR_ARM64));
        builder.threads.truncate(1);
        builder.exception = None;
        let bytes = builder.build().bytes;
        let image = open(&bytes).unwrap();
        assert_eq!(image.system().unwrap().architecture, Architecture::Arm64);
        assert_eq!(
            image.diagnostics(),
            [Diagnostic::ContextUndecoded {
                thread_id: 100,
                exception: false,
                len: 0x4D0,
                reason: ContextIssue::UnsupportedArchitecture
            }]
        );
    }

    #[test]
    fn x86_contexts_decode() {
        let mut builder = sample();
        builder.system = Some(System::with_architecture(test_writer::PROCESSOR_INTEL));
        builder.threads = vec![ThreadSpec {
            id: 9,
            context: Some(x86_context(
                [1, 2, 3, 4, 0x0019_FF00, 6, 7, 8],
                0x0040_1000,
                0x246,
            )),
            ..ThreadSpec::default()
        }];
        builder.exception = None;
        let bytes = builder.build().bytes;
        let image = open(&bytes).unwrap();
        let Some(Registers::X86(registers)) =
            image.threads()[0].context.as_ref().unwrap().registers
        else {
            panic!("x86 context")
        };
        assert_eq!(
            [
                registers.eax,
                registers.ecx,
                registers.edx,
                registers.ebx,
                registers.esp,
                registers.ebp,
                registers.esi,
                registers.edi
            ],
            [1, 2, 3, 4, 0x0019_FF00, 6, 7, 8]
        );
        assert_eq!((registers.eip, registers.eflags), (0x0040_1000, 0x246));
        assert_eq!((registers.cs, registers.ss), (0x23, 0x2B));
        assert_eq!(registers.context_flags & CONTEXT_I386, CONTEXT_I386);
    }

    #[test]
    fn exception_parameter_count_is_capped() {
        let mut builder = sample();
        builder.exception.as_mut().unwrap().parameters = (0..15).collect();
        let bytes = builder.build().bytes;
        assert_eq!(
            open(&bytes).unwrap().exception().unwrap().parameters,
            (0..15).collect::<Vec<u64>>()
        );
        builder.exception.as_mut().unwrap().parameters = (0..16).collect();
        assert!(matches!(
            open(&builder.build().bytes),
            Err(MinidumpError::ExceptionParameters { count: 16 })
        ));
    }

    #[test]
    fn diagnostics_are_capped() {
        let mut builder = sample();
        builder.system = None;
        builder.exception = None;
        builder.threads = (0..1200)
            .map(|id| ThreadSpec {
                id,
                context: Some(vec![0; 16]),
                ..ThreadSpec::default()
            })
            .collect();
        let bytes = builder.build().bytes;
        let image = open(&bytes).unwrap();
        assert_eq!(image.diagnostics().len(), MAX_DIAGNOSTICS + 1);
        assert_eq!(
            image.diagnostics().last(),
            Some(&Diagnostic::Suppressed { count: 200 })
        );
    }

    #[test]
    fn cancellation_stops_the_read() {
        let bytes = sample().build().bytes;
        let cancel = || true;
        assert!(matches!(
            read(&bytes, Limits::DEFAULT, Cancellation::new(&cancel)),
            Err(MinidumpError::Cancelled(_))
        ));
        // A check that fires on the third call stops mid-read.
        let calls = std::cell::Cell::new(0);
        let later = || {
            calls.set(calls.get() + 1);
            calls.get() > 2
        };
        assert!(matches!(
            read(&bytes, Limits::DEFAULT, Cancellation::new(&later)),
            Err(MinidumpError::Cancelled(_))
        ));
    }

    #[test]
    fn cancellation_is_checked_inside_long_loops() {
        /// Reads `bytes`, cancelling on check number `at` (never if `None`),
        /// and returns the result and how many checks were made.
        fn read_counting(bytes: &[u8], at: Option<usize>) -> (bool, usize) {
            let calls = std::cell::Cell::new(0usize);
            let check = || {
                calls.set(calls.get() + 1);
                Some(calls.get()) == at
            };
            let result = read(bytes, Limits::DEFAULT, Cancellation::new(&check));
            if let Err(error) = &result {
                assert!(matches!(error, MinidumpError::Cancelled(_)), "{error}");
            }
            (result.is_ok(), calls.get())
        }
        let short = sample().build().bytes;
        // Three strides more of one-byte ranges than the sample holds.
        let mut builder = sample();
        builder.memory64.extend(
            (0..3 * CANCEL_STRIDE)
                .map(|index| (0x2000_0000 + 0x10 * index as u64, vec![index as u8])),
        );
        let long = builder.build().bytes;
        let (ok, few) = read_counting(&short, None);
        assert!(ok);
        let (ok, many) = read_counting(&long, None);
        assert!(ok);
        // The Memory64 loop and the overlap pass each check again at items
        // CANCEL_STRIDE, 2 * CANCEL_STRIDE and 3 * CANCEL_STRIDE: six more
        // checks, where a reader checking once per stream makes none.
        assert!(many >= few + 6, "{few} checks, then {many}");
        // Whichever check fires, including the last, the read stops.
        for at in 1..=many {
            assert_eq!(read_counting(&long, Some(at)), (false, at), "check {at}");
        }
    }

    /// Invariants every accepted image keeps, whatever the input.
    fn check_invariants(bytes: &[u8], image: &MemoryImage) {
        let len = bytes.len();
        for pair in image.regions().windows(2) {
            assert!(pair[0].end() <= pair[1].start);
        }
        for region in image.regions() {
            assert!(region.span.offset + region.span.len <= len);
            assert!(!region.is_empty());
            let mut out = vec![0u8; region.span.len.min(64)];
            assert_eq!(image.read_into(region.start, &mut out), out.len());
            assert_eq!(image.region_at(region.start), Some(region));
        }
        // Each duplicate matches a kept range, and no kept range absorbs two.
        let mut absorbed = std::collections::BTreeSet::new();
        for diagnostic in image.diagnostics() {
            if let Diagnostic::DuplicateRegion { start, len } = *diagnostic {
                assert!(absorbed.insert(start));
                let kept = image.region_at(start).unwrap();
                assert_eq!((kept.start, kept.len()), (start, len));
            }
        }
        for pair in image.memory_info().windows(2) {
            assert!(pair[0].end() <= pair[1].base);
        }
        for module in image.modules() {
            if module.size != 0 {
                assert_eq!(image.module_at(module.base), Some(module));
            }
            assert!(module.name.chars().all(|c| !c.is_control()));
        }
        for thread in image.threads() {
            assert!(thread.stack.span.offset + thread.stack.span.len <= len);
            if let Some(context) = &thread.context {
                assert!(context.span.offset + context.span.len <= len);
            }
        }
        assert!(image.diagnostics().len() <= MAX_DIAGNOSTICS + 1);
    }

    #[test]
    fn byte_mutations_never_panic() {
        let mut builder = sample();
        builder.memory = vec![(0x6000_0000, pattern(0x40, 4))];
        builder.system.as_mut().unwrap().csd_version = Some("SP1".into());
        // Keep the seed small so mutations land in structure, not bulk bytes.
        builder.memory64 = vec![
            (EXE_BASE, pattern(0x40, 1)),
            (EXE_BASE + 0x40, pattern(0x40, 2)),
        ];
        let seeds = [builder.build().bytes, golden()];
        let mut accepted = 0;
        for (seed_index, seed) in seeds.iter().enumerate() {
            for (case, bytes) in
                mutations::byte_mutations(seed, 4096, 0x0D0C_0FFE + seed_index as u64).enumerate()
            {
                match open(&bytes) {
                    Ok(image) => {
                        accepted += 1;
                        check_invariants(&bytes, &image);
                    }
                    Err(error) => assert!(!error.to_string().is_empty(), "case {case}"),
                }
            }
        }
        assert!(accepted > 0);
    }

    /// Reads a real dump named by `ALETHEIA_TEST_MINIDUMP` (for example a
    /// WER dump from `%LOCALAPPDATA%\CrashDumps`) and checks the reader's
    /// invariants and that thread contexts decode. Nothing is written.
    #[test]
    #[ignore = "needs ALETHEIA_TEST_MINIDUMP"]
    fn reads_a_real_dump() {
        let Some(path) = std::env::var_os("ALETHEIA_TEST_MINIDUMP") else {
            eprintln!("NOT RUN: ALETHEIA_TEST_MINIDUMP is unset");
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        let image = open(&bytes).unwrap();
        check_invariants(&bytes, &image);
        let system = image.system().expect("system info");
        assert!(!image.modules().is_empty());
        assert!(!image.threads().is_empty());
        let mut in_module = 0;
        for thread in image.threads() {
            let registers = thread.context.as_ref().and_then(|c| c.registers.as_ref());
            let ip = match registers {
                Some(Registers::X64(r)) => r.rip,
                Some(Registers::X86(r)) => u64::from(r.eip),
                None => panic!("undecoded context: {:?}", image.diagnostics()),
            };
            in_module += usize::from(image.module_at(ip).is_some());
        }
        let pdb70 = image
            .modules()
            .iter()
            .filter(|m| matches!(m.codeview, Some(CodeView::Pdb70 { .. })))
            .count();
        eprintln!(
            "arch {:?} build {}: {} streams, {} modules ({pdb70} RSDS), {} threads \
             ({in_module} with IP in a module), {} regions ({} bytes), {} memory info, \
             {} thread info, exception {}, {} diagnostics",
            system.architecture,
            system.build_number,
            image.streams().len(),
            image.modules().len(),
            image.threads().len(),
            image.regions().len(),
            image.regions().iter().map(Region::len).sum::<u64>(),
            image.memory_info().len(),
            image.thread_info().len(),
            image.exception().is_some(),
            image.diagnostics().len(),
        );
        assert!(pdb70 > 0);
        assert!(in_module > 0);
        assert!(image.modules().iter().all(|m| !m.name.is_empty()));
    }
}
