//! RPC interfaces recovered from MIDL stub structures (suite plan T20 §4.5,
//! package T20-P4).
//!
//! [`scan`] finds the NDR 2.0 transfer-syntax GUID
//! `8a885d04-1ceb-11c9-9fe8-08002b104860` and the NDR64 GUID
//! `71710533-beba-4937-8319-b5dbef9ccc36` in section data (at most
//! [`MAX_ANCHORS`] hits) and tries each hit as the `TransferSyntax` field of
//! an `RPC_SERVER_INTERFACE` or `RPC_CLIENT_INTERFACE`. A candidate is kept
//! when its `Length` equals the structure size for the image's pointer width
//! (0x60 for PE32+, 0x44 for PE32), its transfer syntax and version are NDR
//! 2.0 or NDR64 1.0, and every non-null pointer field maps into a section
//! and, when the image has a base-relocation directory, is relocation-backed.
//! From a kept interface the scan follows `RPC_DISPATCH_TABLE`,
//! `MIDL_SERVER_INFO` (server) or `MIDL_STUBLESS_PROXY_INFO` (client),
//! `MIDL_STUB_DESC`, the `MIDL_SYNTAX_INFO` array, and the protocol-sequence
//! endpoints, under the same pointer rules; each server opnum gets its
//! server routine and, for NDR 2.0, its Oi2 procedure header and parameters
//! from [`ndr`]. NDR64 procedures are listed by opnum only; their formats
//! decode in T20-M15. Client procedures are linked from `NdrClientCall*`
//! sites in T20-M3.
//!
//! The structure offsets come from `rpcdcep.h` and `rpcndr.h` as written from
//! memory (T20 §2, "Not verified"); T20-M3 checks them against MIDL output.
//!
//! Relocations: a pointer slot missing from a relocation list that stopped
//! early (the metadata reader's 8,192-slot or 4,096-block cap, or a malformed
//! block) is not evidence against the structure. It is counted, reported as
//! [`RpcDiagnostic::RelocationsTruncated`], and makes the interface
//! heuristic; with a complete list the same gap rejects the structure.
//! Without a relocation directory every interface is heuristic.
//!
//! Labels: this module never proves an interface by itself. A validated
//! structure becomes "proved by structure" only when code links it (T20-M3
//! finds the `RpcServerRegisterIf*` or `Ndr*Call*` site) and its pointers are
//! relocation-backed; [`Interface::claim`] states that rule. Results are
//! module-local types; T20-M3 maps them into `aletheia-surface` entries.
//!
//! Hostile input: every structure read goes through
//! `pe::codeview::mapped_offset`, counts are checked against their caps
//! before anything is read for them, strings stop at 256 bytes, and format
//! strings are bounded slices (see [`ndr`]).
//!
//! Output is bounded by the input's size, not only by per-structure caps,
//! because many interfaces may share one dispatch table and format string
//! and procedure headers may overlap. The scan holds a pool of
//! [`work_units`]`(input length)` units, [`MIN_WORK_UNITS`] plus one per
//! [`INPUT_BYTES_PER_WORK_UNIT`] input bytes. Each listed procedure,
//! procedure header, parameter descriptor, and type descriptor costs one
//! unit and each protocol-sequence endpoint [`ENDPOINT_WORK_UNITS`], paid
//! before the item is built, and no unit keeps more than
//! [`MAX_BYTES_PER_WORK_UNIT`] bytes, its diagnostics included. Procedures,
//! parameters, endpoints, and diagnostics therefore hold at most
//! `MAX_BYTES_PER_WORK_UNIT * work_units(len)` bytes: 64 bytes per input
//! byte plus 2.5 MiB. Anchors, interface headers, and syntax infos are capped
//! by count. A spent pool stops listing and is reported as
//! [`Budget::DecodeWork`].

pub mod ndr;

use crate::analysis::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::guid::Guid;
use crate::pe::PeInfo;
use crate::pe::codeview::mapped_offset;
use crate::pe::metadata::Report;
use ndr::{FormatString, FormatStringKind, NdrError, NdrLimits, TypeStop, VisitBudget};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

/// NDR 2.0 transfer syntax (version 2.0).
pub const NDR20_TRANSFER_SYNTAX: Guid = Guid::from_fields(
    0x8a88_5d04,
    0x1ceb,
    0x11c9,
    [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60],
);
/// NDR64 transfer syntax (version 1.0).
pub const NDR64_TRANSFER_SYNTAX: Guid = Guid::from_fields(
    0x7171_0533,
    0xbeba,
    0x4937,
    [0x83, 0x19, 0xb5, 0xdb, 0xef, 0x9c, 0xcc, 0x36],
);

/// Transfer-syntax hits examined per image (T20 §4.15).
pub const MAX_ANCHORS: usize = 4_096;
pub const DEFAULT_MAX_INTERFACES: usize = 64;
pub const MAX_INTERFACES_CAP: usize = 256;
pub const DEFAULT_MAX_PROCEDURES: usize = 1_024;
pub const MAX_PROCEDURES_CAP: usize = 4_096;
/// `RpcProtseqEndpointCount` values above this reject the interface.
pub const MAX_PROTSEQ_ENDPOINTS: u32 = 64;
/// `nCount` values above this reject the server or proxy info.
pub const MAX_SYNTAXES: u64 = 4;
/// Protocol-sequence and endpoint strings stop here.
pub const MAX_STRING_BYTES: usize = 256;
/// The decoding pool of every scan: one interface's worth at the default
/// budgets (its procedures listed and its format offsets visited).
pub const MIN_WORK_UNITS: usize = DEFAULT_MAX_PROCEDURES + ndr::DEFAULT_MAX_OFFSETS_VISITED;
/// The pool grows by one unit for this many input bytes.
pub const INPUT_BYTES_PER_WORK_UNIT: usize = 8;
/// The most bytes one unit of work keeps: a listed procedure with its two
/// array-entry rejections, a header with its unknown extension bytes, or a
/// parameter with its diagnostic.
pub const MAX_BYTES_PER_WORK_UNIT: usize = 512;
/// An endpoint keeps two strings of up to [`MAX_STRING_BYTES`] each.
pub const ENDPOINT_WORK_UNITS: usize = 2;

/// The decoding work a scan of `input_len` bytes may spend (see the module
/// documentation).
pub const fn work_units(input_len: usize) -> usize {
    MIN_WORK_UNITS.saturating_add(input_len / INPUT_BYTES_PER_WORK_UNIT)
}

/// `Length` plus `InterfaceId` precede `TransferSyntax` at both widths.
const TRANSFER_SYNTAX_OFFSET: u32 = 24;
/// `RPC_SYNTAX_IDENTIFIER`: a GUID and two 16-bit version numbers.
const SYNTAX_ID_BYTES: usize = 20;
const IMAGE_REL_BASED_HIGHLOW: u8 = 3;
const IMAGE_REL_BASED_DIR64: u8 = 10;
const BASE_RELOCATION_DIRECTORY: u8 = 5;
const RELOCATION_BLOCK_HEADER: usize = 8;
const OPTIONAL_HEADER_MAGIC_PE32: u16 = 0x10b;
const OPTIONAL_HEADER_MAGIC_PE32_PLUS: u16 = 0x20b;

/// The image's pointer width, from the optional-header magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerWidth {
    Bits32,
    Bits64,
}

impl PointerWidth {
    pub const fn bytes(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }

    /// `sizeof(RPC_SERVER_INTERFACE)`, which `RPC_CLIENT_INTERFACE` shares.
    pub const fn interface_size(self) -> u32 {
        match self {
            Self::Bits32 => 0x44,
            Self::Bits64 => 0x60,
        }
    }

    /// Read from the raw optional header, bounded by `SizeOfHeaders`.
    pub fn from_image(raw: &[u8], pe: &PeInfo) -> Option<Self> {
        if !pe.ok {
            return None;
        }
        let e_lfanew = le_u32(raw.get(0x3c..0x40)?, 0) as usize;
        let magic_at = e_lfanew.checked_add(24)?;
        if magic_at.checked_add(2)? > pe.size_of_headers as usize {
            return None;
        }
        match le_u16(raw.get(magic_at..magic_at + 2)?, 0) {
            OPTIONAL_HEADER_MAGIC_PE32 => Some(Self::Bits32),
            OPTIONAL_HEADER_MAGIC_PE32_PLUS => Some(Self::Bits64),
            _ => None,
        }
    }

    fn read(self, bytes: &[u8], at: usize) -> u64 {
        match self {
            Self::Bits32 => u64::from(le_u32(bytes, at)),
            Self::Bits64 => le_u64(bytes, at),
        }
    }

    /// Offset of the first pointer after an `RPC_SYNTAX_IDENTIFIER`.
    const fn after_syntax_id(self) -> usize {
        SYNTAX_ID_BYTES.next_multiple_of(self.bytes())
    }
}

/// Field offsets of `RPC_SERVER_INTERFACE` / `RPC_CLIENT_INTERFACE`.
struct InterfaceLayout {
    size: usize,
    dispatch: usize,
    protseq_count: usize,
    protseq: usize,
    manager: usize,
    interpreter: usize,
    flags: usize,
}

impl InterfaceLayout {
    const fn of(width: PointerWidth) -> Self {
        match width {
            PointerWidth::Bits32 => Self {
                size: 0x44,
                dispatch: 44,
                protseq_count: 48,
                protseq: 52,
                manager: 56,
                interpreter: 60,
                flags: 64,
            },
            PointerWidth::Bits64 => Self {
                size: 0x60,
                dispatch: 48,
                protseq_count: 56,
                protseq: 64,
                manager: 72,
                interpreter: 80,
                flags: 88,
            },
        }
    }
}

/// A recognized transfer syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Syntax {
    Ndr20,
    Ndr64,
}

impl Syntax {
    pub const fn guid(self) -> Guid {
        match self {
            Self::Ndr20 => NDR20_TRANSFER_SYNTAX,
            Self::Ndr64 => NDR64_TRANSFER_SYNTAX,
        }
    }

    pub const fn version(self) -> (u16, u16) {
        match self {
            Self::Ndr20 => (2, 0),
            Self::Ndr64 => (1, 0),
        }
    }

    fn identify(id: &SyntaxId) -> Option<Self> {
        [Self::Ndr20, Self::Ndr64]
            .into_iter()
            .find(|syntax| syntax.guid() == id.guid && syntax.version() == (id.major, id.minor))
    }
}

/// An `RPC_SYNTAX_IDENTIFIER` (also an interface UUID and version).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxId {
    pub guid: Guid,
    pub major: u16,
    pub minor: u16,
}

impl SyntaxId {
    fn read(bytes: &[u8], at: usize) -> Self {
        Self {
            guid: bytes
                .get(at..)
                .and_then(Guid::from_slice)
                .unwrap_or(Guid::NIL),
            major: le_u16(bytes, at + 16),
            minor: le_u16(bytes, at + 18),
        }
    }
}

/// Why the relocation list may miss slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationCause {
    /// The metadata reader stopped at `MAX_RELOC_SLOTS` (8,192).
    SlotCap,
    /// The metadata reader stopped at `MAX_RELOC_BLOCKS` (4,096).
    BlockCap,
    /// The directory or one of its blocks is malformed.
    Malformed,
}

/// What the image's relocation list can say about a pointer slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelocationState {
    Complete,
    Truncated {
        cause: TruncationCause,
    },
    /// No base-relocation directory.
    Absent,
}

/// How an interface's pointers are backed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationBasis {
    /// Every pointer slot read has a pointer-sized relocation.
    Backed,
    /// Some slot is missing from a relocation list that stopped early.
    Truncated,
    /// The image has no relocation directory.
    Absent,
}

/// The pointer-sized relocation slots and how complete the list is.
#[derive(Debug, Clone)]
struct Relocations {
    state: RelocationState,
    slots: BTreeSet<u32>,
}

impl Relocations {
    fn from_report(report: &Report, width: PointerWidth) -> Self {
        let Some(directory) = report
            .directories
            .iter()
            .find(|directory| directory.index == BASE_RELOCATION_DIRECTORY && directory.size > 0)
        else {
            return Self {
                state: RelocationState::Absent,
                slots: BTreeSet::new(),
            };
        };
        let kind = match width {
            PointerWidth::Bits32 => IMAGE_REL_BASED_HIGHLOW,
            PointerWidth::Bits64 => IMAGE_REL_BASED_DIR64,
        };
        let slots = report
            .relocations
            .iter()
            .filter(|relocation| relocation.type_id == kind)
            .map(|relocation| relocation.target_rva)
            .collect();
        // The reader's stop messages (`pe/metadata/tables.rs`).
        let stop = report.warnings.iter().find_map(|warning| {
            if warning.starts_with("Base relocation scan stopped at ") {
                Some(if warning.ends_with("slots.") {
                    TruncationCause::SlotCap
                } else {
                    TruncationCause::BlockCap
                })
            } else if warning.starts_with("Base relocation directory ends in a truncated")
                || warning.starts_with("Base relocation block at directory offset")
                || warning.starts_with("Base relocation HIGHADJ entry is missing")
            {
                Some(TruncationCause::Malformed)
            } else {
                None
            }
        });
        let malformed = directory.span.is_none() || directory.size < RELOCATION_BLOCK_HEADER;
        let state = match (stop, malformed) {
            (Some(cause), _) => RelocationState::Truncated { cause },
            (None, true) => RelocationState::Truncated {
                cause: TruncationCause::Malformed,
            },
            (None, false) => RelocationState::Complete,
        };
        Self { state, slots }
    }
}

/// Scan budgets (T20 §4.15). The anchor budget is fixed at
/// [`MAX_ANCHORS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcLimits {
    pub max_interfaces: usize,
    pub max_procedures: usize,
    pub ndr: NdrLimits,
}

impl Default for RpcLimits {
    fn default() -> Self {
        Self {
            max_interfaces: DEFAULT_MAX_INTERFACES,
            max_procedures: DEFAULT_MAX_PROCEDURES,
            ndr: NdrLimits::default(),
        }
    }
}

impl RpcLimits {
    /// Budgets clamped to the caps.
    pub fn new(max_interfaces: usize, max_procedures: usize, ndr: NdrLimits) -> Self {
        Self {
            max_interfaces: max_interfaces.min(MAX_INTERFACES_CAP),
            max_procedures: max_procedures.min(MAX_PROCEDURES_CAP),
            ndr: NdrLimits::new(
                ndr.max_procedure_bytes,
                ndr.max_nesting,
                ndr.max_offsets_visited,
            ),
        }
    }
}

/// The structure a diagnostic names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructureKind {
    Interface,
    DispatchTable,
    /// One entry of an `RPC_DISPATCH_TABLE` function array.
    DispatchEntry,
    ServerInfo,
    /// One entry of `MIDL_SERVER_INFO.DispatchTable`.
    ServerRoutine,
    ProxyInfo,
    StubDescriptor,
    SyntaxInfo,
    ProtseqEndpoint,
}

/// Why a structure was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RejectReason {
    /// The structure's bytes do not map to file data in one section.
    Unmapped {
        size: u32,
    },
    Length {
        found: u32,
        expected: u32,
    },
    UnknownSyntax {
        syntax: SyntaxId,
    },
    PointerUnmapped {
        field: String,
        value: u64,
    },
    PointerUnrelocated {
        field: String,
        slot_rva: u32,
    },
    MissingPointer {
        field: String,
    },
    CountTooLarge {
        field: String,
        count: u64,
        limit: u64,
    },
}

/// A budget that stopped the scan short.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Budget {
    Anchors {
        limit: u32,
    },
    Interfaces {
        limit: u32,
    },
    Procedures {
        declared: u32,
        listed: u32,
    },
    FormatOffsetsVisited {
        limit: u32,
    },
    /// The scan-wide decoding pool ([`work_units`]) is spent.
    DecodeWork {
        limit: u32,
    },
}

/// Module-local diagnostics; T20-M3 maps them into the report's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RpcDiagnostic {
    /// Not a PE32 or PE32+ image.
    ImageUnsupported,
    StructureRejected {
        rva: u32,
        structure: StructureKind,
        reason: RejectReason,
    },
    /// Pointer slots of a kept structure that a truncated relocation list
    /// does not cover.
    RelocationsTruncated {
        rva: u32,
        structure: StructureKind,
        unbacked_slots: u32,
        cause: TruncationCause,
    },
    FormatUnsupported {
        interface_rva: u32,
        opnum: u32,
        string: FormatStringKind,
        code: u8,
        offset: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rva: Option<u32>,
    },
    BudgetHit {
        which: Budget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rva: Option<u32>,
    },
}

impl RpcDiagnostic {
    /// True when the diagnostic means an item may be missing.
    pub fn makes_partial(&self) -> bool {
        matches!(self, Self::ImageUnsupported | Self::BudgetHit { .. })
    }
}

/// What a transfer-syntax hit turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AnchorRole {
    /// The `TransferSyntax` field of a kept interface.
    InterfaceTransferSyntax { interface_rva: u32 },
    /// An entry of a kept interface's `MIDL_SYNTAX_INFO` array.
    SyntaxInfo { interface_rva: u32, index: u32 },
    /// The `pTransferSyntax` target of a kept interface's server or proxy
    /// info.
    TransferSyntaxReference { interface_rva: u32 },
    /// Not a valid interface and not referenced by one; a
    /// `StructureRejected` diagnostic says why.
    Rejected,
    /// Not examined because the interface budget was spent.
    NotExamined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub rva: u32,
    pub syntax: Syntax,
    pub role: AnchorRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    /// `DispatchTable` is set.
    Server,
    /// `DispatchTable` is null.
    Client,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtseqEndpoint {
    pub rva: u32,
    /// Printable ASCII of at most 256 bytes, or `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protseq: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

/// `RPC_DISPATCH_TABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchTable {
    pub rva: u32,
    pub declared_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries_rva: Option<u32>,
    /// Procedures listed: the declared count up to the procedure budget.
    pub listed: u32,
}

/// `MIDL_SERVER_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub rva: u32,
    pub stub_descriptor_rva: u32,
    pub routines_rva: u32,
    pub proc_string_rva: u32,
    pub format_offsets_rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thunk_table_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_syntax_rva: Option<u32>,
    pub syntax_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax_info_rva: Option<u32>,
}

/// `MIDL_STUBLESS_PROXY_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub rva: u32,
    pub stub_descriptor_rva: u32,
    pub proc_string_rva: u32,
    pub format_offsets_rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_syntax_rva: Option<u32>,
    pub syntax_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax_info_rva: Option<u32>,
}

/// The fields of `MIDL_STUB_DESC` this scan uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StubDescriptor {
    pub rva: u32,
    /// `RpcInterfaceInformation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_rva: Option<u32>,
    /// True when `RpcInterfaceInformation` points back at the interface.
    pub links_interface: bool,
    /// `pFormatTypes`, the type format string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_types_rva: Option<u32>,
    pub version: u32,
    pub midl_version: u32,
}

/// One `MIDL_SYNTAX_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxInfo {
    pub rva: u32,
    pub index: u32,
    pub id: SyntaxId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax: Option<Syntax>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_table_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_string_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_offsets_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_string_rva: Option<u32>,
}

/// What is known about one procedure's format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProcedureFormat {
    Decoded {
        procedure: ndr::Procedure,
    },
    Failed {
        error: NdrError,
    },
    /// An NDR64 interface; its formats decode in T20-M15.
    Ndr64Deferred,
    /// The server info was missing or rejected.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Procedure {
    pub opnum: u32,
    /// The `RPC_DISPATCH_TABLE` entry (the runtime's `NdrServerCall*`
    /// thunk in MIDL output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_rva: Option<u32>,
    /// The server routine from `MIDL_SERVER_INFO.DispatchTable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routine_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_offset: Option<u16>,
    pub format: ProcedureFormat,
}

/// One kept `RPC_SERVER_INTERFACE` or `RPC_CLIENT_INTERFACE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub rva: u32,
    pub kind: InterfaceKind,
    pub length: u32,
    /// The interface UUID and version.
    pub interface_id: SyntaxId,
    pub transfer_syntax: Syntax,
    /// `Flags`, raw.
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_table_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protseq_endpoint_rva: Option<u32>,
    pub protseq_endpoints: Vec<ProtseqEndpoint>,
    /// `DefaultManagerEpv` (server) or `Reserved` (client), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager_epv_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter_info_rva: Option<u32>,
    /// Backing of every pointer slot read for this interface, nested
    /// structures included.
    pub relocations: RelocationBasis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch: Option<DispatchTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_info: Option<ServerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_info: Option<ProxyInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_descriptor: Option<StubDescriptor>,
    pub syntaxes: Vec<SyntaxInfo>,
    pub procedures: Vec<Procedure>,
}

/// The claim an interface supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Claim {
    /// Proved by structure: linked from code and fully relocation-backed.
    ProvedByStructure,
    Heuristic {
        reasons: Vec<HeuristicReason>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeuristicReason {
    /// Found only by the anchor scan; no code site passes the structure.
    AnchorOnly,
    RelocationsTruncated,
    NoRelocations,
}

impl Interface {
    /// The claim label (T20 §4.5): proved by structure only when code links
    /// the structure (`linked_from_code`, decided by T20-M3 from an
    /// `RpcServerRegisterIf*` `IfSpec` argument or an `Ndr*Call*` stub
    /// descriptor) and every pointer read is relocation-backed.
    pub fn claim(&self, linked_from_code: bool) -> Claim {
        let mut reasons = Vec::new();
        if !linked_from_code {
            reasons.push(HeuristicReason::AnchorOnly);
        }
        match self.relocations {
            RelocationBasis::Backed => {}
            RelocationBasis::Truncated => reasons.push(HeuristicReason::RelocationsTruncated),
            RelocationBasis::Absent => reasons.push(HeuristicReason::NoRelocations),
        }
        if reasons.is_empty() {
            Claim::ProvedByStructure
        } else {
            Claim::Heuristic { reasons }
        }
    }

    /// Transfer-syntax identifiers this interface's structures point at.
    fn syntax_references(&self, out: &mut BTreeMap<u32, AnchorRole>) {
        let interface_rva = self.rva;
        let reference = self
            .server_info
            .and_then(|info| info.transfer_syntax_rva)
            .or_else(|| self.proxy_info.and_then(|info| info.transfer_syntax_rva));
        if let Some(rva) = reference {
            out.entry(rva)
                .or_insert(AnchorRole::TransferSyntaxReference { interface_rva });
        }
        for info in &self.syntaxes {
            out.entry(info.rva).or_insert(AnchorRole::SyntaxInfo {
                interface_rva,
                index: info.index,
            });
        }
    }
}

/// The result of one scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcScan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<PointerWidth>,
    pub relocations: RelocationState,
    /// Every transfer-syntax hit examined, by RVA.
    pub anchors: Vec<Anchor>,
    pub interfaces: Vec<Interface>,
    pub diagnostics: Vec<RpcDiagnostic>,
    /// False when a budget stopped the scan or the image is not PE.
    pub complete: bool,
}

/// [`scan`] over a snapshot's bytes and metadata.
pub fn scan_snapshot(
    snapshot: &AnalysisSnapshot,
    limits: &RpcLimits,
    cancel: Cancellation<'_>,
) -> Result<RpcScan, Cancelled> {
    let metadata = snapshot.pe_metadata(cancel)?;
    let raw = snapshot.file_bytes(0..snapshot.byte_len()).unwrap_or(&[]);
    scan(raw, &snapshot.pe, &metadata, limits, cancel)
}

/// Find and decode the RPC interfaces of one image. `metadata` must be
/// `pe::metadata::inspect` of the same bytes; its relocation list and
/// warnings decide relocation backing.
pub fn scan(
    raw: &[u8],
    pe: &PeInfo,
    metadata: &Report,
    limits: &RpcLimits,
    cancel: Cancellation<'_>,
) -> Result<RpcScan, Cancelled> {
    cancel.check()?;
    let Some(width) = PointerWidth::from_image(raw, pe) else {
        return Ok(RpcScan {
            width: None,
            relocations: RelocationState::Absent,
            anchors: Vec::new(),
            interfaces: Vec::new(),
            diagnostics: vec![RpcDiagnostic::ImageUnsupported],
            complete: false,
        });
    };
    let limits = RpcLimits::new(limits.max_interfaces, limits.max_procedures, limits.ndr);
    let relocations = Relocations::from_report(metadata, width);
    let work_limit = work_units(raw.len());
    let image = Image {
        raw,
        pe,
        width,
        relocations: &relocations,
        work: Cell::new(work_limit),
        work_limit,
    };
    let mut diagnostics = Vec::new();
    let hits = anchor_hits(raw, pe, &mut diagnostics, cancel)?;
    let mut anchors = Vec::with_capacity(hits.len());
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut rejected = Vec::new();
    let mut interface_budget_hit = false;
    for (rva, syntax) in hits {
        cancel.check()?;
        if interfaces.len() >= limits.max_interfaces {
            if !interface_budget_hit {
                interface_budget_hit = true;
                diagnostics.push(RpcDiagnostic::BudgetHit {
                    which: Budget::Interfaces {
                        limit: limits.max_interfaces as u32,
                    },
                    rva: Some(rva),
                });
            }
            anchors.push(Anchor {
                rva,
                syntax,
                role: AnchorRole::NotExamined,
            });
            continue;
        }
        match image.interface(rva) {
            Ok(Candidate {
                mut interface,
                unbacked,
                protseq_count,
            }) => {
                let mut tally = Tally::default();
                image.accept(
                    interface.rva,
                    StructureKind::Interface,
                    Ok(((), unbacked)),
                    &mut tally,
                    &mut diagnostics,
                );
                let nested = Nested {
                    protseq_count,
                    tally,
                };
                image.decode_nested(&mut interface, &limits, nested, &mut diagnostics, cancel)?;
                anchors.push(Anchor {
                    rva,
                    syntax,
                    role: AnchorRole::InterfaceTransferSyntax {
                        interface_rva: interface.rva,
                    },
                });
                interfaces.push(interface);
            }
            Err((at, reason)) => rejected.push((rva, syntax, at, reason)),
        }
    }
    let mut references = BTreeMap::new();
    for interface in &interfaces {
        interface.syntax_references(&mut references);
    }
    for (rva, syntax, at, reason) in rejected {
        let role = match references.get(&rva) {
            Some(role) => *role,
            None => {
                diagnostics.push(RpcDiagnostic::StructureRejected {
                    rva: at,
                    structure: StructureKind::Interface,
                    reason,
                });
                AnchorRole::Rejected
            }
        };
        anchors.push(Anchor { rva, syntax, role });
    }
    anchors.sort_by_key(|anchor| anchor.rva);
    let complete = !diagnostics.iter().any(RpcDiagnostic::makes_partial);
    Ok(RpcScan {
        width: Some(width),
        relocations: relocations.state,
        anchors,
        interfaces,
        diagnostics,
        complete,
    })
}

/// A bounded view of the format string that starts at `rva`, ending where
/// its section's file data ends.
pub fn format_string<'a>(raw: &'a [u8], pe: &PeInfo, rva: u32) -> Option<FormatString<'a>> {
    tail(raw, pe, rva, ndr::MAX_FORMAT_STRING_BYTES)
        .map(|bytes| FormatString::new(bytes, Some(rva)))
}

fn tail<'a>(raw: &'a [u8], pe: &PeInfo, rva: u32, max: usize) -> Option<&'a [u8]> {
    let start = mapped_offset(raw, pe, rva, 1)?;
    let (_, end) = crate::pe::rva_range(&pe.sections, pe.size_of_headers, rva, 1, raw.len())?;
    raw.get(start..end.min(start.saturating_add(max)))
}

/// Transfer-syntax hits in section file data, by RVA, at most
/// [`MAX_ANCHORS`].
fn anchor_hits(
    raw: &[u8],
    pe: &PeInfo,
    diagnostics: &mut Vec<RpcDiagnostic>,
    cancel: Cancellation<'_>,
) -> Result<Vec<(u32, Syntax)>, Cancelled> {
    let ndr20 = NDR20_TRANSFER_SYNTAX.to_bytes();
    let ndr64 = NDR64_TRANSFER_SYNTAX.to_bytes();
    let finders = [
        (Syntax::Ndr20, memchr::memmem::Finder::new(&ndr20)),
        (Syntax::Ndr64, memchr::memmem::Finder::new(&ndr64)),
    ];
    let mut hits = BTreeMap::new();
    let mut capped = false;
    'sections: for section in &pe.sections {
        cancel.check()?;
        if section.raw_ptr == 0 || section.raw_size == 0 {
            continue;
        }
        let start = section.raw_ptr as usize;
        let end = start
            .saturating_add(section.raw_size as usize)
            .min(raw.len());
        let Some(data) = raw.get(start..end) else {
            continue;
        };
        for (syntax, finder) in &finders {
            for offset in finder.find_iter(data) {
                let Some(rva) = u32::try_from(offset)
                    .ok()
                    .and_then(|offset| section.vaddr.checked_add(offset))
                else {
                    continue;
                };
                if hits.len() >= MAX_ANCHORS && !hits.contains_key(&rva) {
                    capped = true;
                    break 'sections;
                }
                hits.entry(rva).or_insert(*syntax);
            }
        }
    }
    if capped {
        diagnostics.push(RpcDiagnostic::BudgetHit {
            which: Budget::Anchors {
                limit: MAX_ANCHORS as u32,
            },
            rva: None,
        });
    }
    Ok(hits.into_iter().collect())
}

/// Pointer slots of an interface's structures that a truncated relocation
/// list does not cover.
#[derive(Debug, Default)]
struct Tally {
    unbacked: u32,
}

type Decoded<T> = Result<(T, u32), RejectReason>;

/// A validated interface before its nested structures are read.
struct Candidate {
    interface: Interface,
    unbacked: u32,
    protseq_count: u32,
}

/// What `decode_nested` carries over from validation.
struct Nested {
    protseq_count: u32,
    tally: Tally,
}

struct Image<'a> {
    raw: &'a [u8],
    pe: &'a PeInfo,
    width: PointerWidth,
    relocations: &'a Relocations,
    /// Work units left in the scan's decoding pool.
    work: Cell<usize>,
    /// The pool's size, for the diagnostic.
    work_limit: usize,
}

impl<'a> Image<'a> {
    /// Spend `units` of the scan's pool, or none when fewer are left.
    fn spend(&self, units: usize) -> bool {
        let left = self.work.get();
        if left < units {
            return false;
        }
        self.work.set(left - units);
        true
    }

    fn work_spent(&self, rva: u32) -> RpcDiagnostic {
        RpcDiagnostic::BudgetHit {
            which: Budget::DecodeWork {
                limit: u32::try_from(self.work_limit).unwrap_or(u32::MAX),
            },
            rva: Some(rva),
        }
    }

    fn bytes(&self, rva: u32, size: usize) -> Option<&'a [u8]> {
        let offset = mapped_offset(self.raw, self.pe, rva, size)?;
        self.raw.get(offset..offset.checked_add(size)?)
    }

    fn structure(&self, rva: u32, size: usize) -> Result<&'a [u8], RejectReason> {
        self.bytes(rva, size)
            .ok_or(RejectReason::Unmapped { size: size as u32 })
    }

    /// The RVA a VA points at, when it lies inside a section.
    fn target_rva(&self, va: u64) -> Option<u32> {
        let rva = u32::try_from(va.checked_sub(self.pe.image_base)?).ok()?;
        if rva == 0 || rva >= self.pe.size_of_image {
            return None;
        }
        self.pe
            .sections
            .iter()
            .any(|section| {
                let base = u64::from(section.vaddr);
                let extent = u64::from(section.vsize.max(section.raw_size));
                base <= u64::from(rva) && u64::from(rva) < base + extent
            })
            .then_some(rva)
    }

    /// Check the pointer stored at `bytes[at..]` of the structure at
    /// `structure_rva`. Null is `None`.
    fn pointer(
        &self,
        structure_rva: u32,
        bytes: &[u8],
        at: usize,
        field: &str,
        unbacked: &mut u32,
    ) -> Result<Option<u32>, RejectReason> {
        let value = self.width.read(bytes, at);
        if value == 0 {
            return Ok(None);
        }
        let target = self
            .target_rva(value)
            .ok_or_else(|| RejectReason::PointerUnmapped {
                field: field.into(),
                value,
            })?;
        let slot_rva = structure_rva.saturating_add(at as u32);
        if !self.relocations.slots.contains(&slot_rva) {
            match self.relocations.state {
                RelocationState::Absent => {}
                RelocationState::Truncated { .. } => *unbacked += 1,
                RelocationState::Complete => {
                    return Err(RejectReason::PointerUnrelocated {
                        field: field.into(),
                        slot_rva,
                    });
                }
            }
        }
        Ok(Some(target))
    }

    fn required(
        &self,
        structure_rva: u32,
        bytes: &[u8],
        at: usize,
        field: &str,
        unbacked: &mut u32,
    ) -> Result<u32, RejectReason> {
        self.pointer(structure_rva, bytes, at, field, unbacked)?
            .ok_or_else(|| RejectReason::MissingPointer {
                field: field.into(),
            })
    }

    /// Record a decoded structure's outcome: a rejection, or the slots a
    /// truncated relocation list left unbacked.
    fn accept<T>(
        &self,
        rva: u32,
        structure: StructureKind,
        result: Decoded<T>,
        tally: &mut Tally,
        diagnostics: &mut Vec<RpcDiagnostic>,
    ) -> Option<T> {
        match result {
            Ok((value, unbacked)) => {
                if unbacked != 0
                    && let RelocationState::Truncated { cause } = self.relocations.state
                {
                    tally.unbacked = tally.unbacked.saturating_add(unbacked);
                    diagnostics.push(RpcDiagnostic::RelocationsTruncated {
                        rva,
                        structure,
                        unbacked_slots: unbacked,
                        cause,
                    });
                }
                Some(value)
            }
            Err(reason) => {
                diagnostics.push(RpcDiagnostic::StructureRejected {
                    rva,
                    structure,
                    reason,
                });
                None
            }
        }
    }

    /// Validate the interface whose `TransferSyntax` is at `hit`. The error
    /// carries the RVA the rejection names.
    fn interface(&self, hit: u32) -> Result<Candidate, (u32, RejectReason)> {
        let layout = InterfaceLayout::of(self.width);
        let Some(rva) = hit.checked_sub(TRANSFER_SYNTAX_OFFSET) else {
            return Err((
                hit,
                RejectReason::Unmapped {
                    size: layout.size as u32,
                },
            ));
        };
        let reject = |reason| (rva, reason);
        let bytes = self.structure(rva, layout.size).map_err(reject)?;
        let length = le_u32(bytes, 0);
        if length != layout.size as u32 {
            return Err(reject(RejectReason::Length {
                found: length,
                expected: layout.size as u32,
            }));
        }
        let interface_id = SyntaxId::read(bytes, 4);
        let transfer = SyntaxId::read(bytes, TRANSFER_SYNTAX_OFFSET as usize);
        let transfer_syntax = Syntax::identify(&transfer)
            .ok_or(RejectReason::UnknownSyntax { syntax: transfer })
            .map_err(reject)?;
        let mut unbacked = 0;
        let dispatch_table_rva = self
            .pointer(rva, bytes, layout.dispatch, "DispatchTable", &mut unbacked)
            .map_err(reject)?;
        let protseq_count = le_u32(bytes, layout.protseq_count);
        if protseq_count > MAX_PROTSEQ_ENDPOINTS {
            return Err(reject(RejectReason::CountTooLarge {
                field: "RpcProtseqEndpointCount".into(),
                count: u64::from(protseq_count),
                limit: u64::from(MAX_PROTSEQ_ENDPOINTS),
            }));
        }
        let protseq_endpoint_rva = self
            .pointer(
                rva,
                bytes,
                layout.protseq,
                "RpcProtseqEndpoint",
                &mut unbacked,
            )
            .map_err(reject)?;
        if protseq_count != 0 && protseq_endpoint_rva.is_none() {
            return Err(reject(RejectReason::MissingPointer {
                field: "RpcProtseqEndpoint".into(),
            }));
        }
        let manager_epv_rva = self
            .pointer(
                rva,
                bytes,
                layout.manager,
                "DefaultManagerEpv",
                &mut unbacked,
            )
            .map_err(reject)?;
        let interpreter_info_rva = self
            .pointer(
                rva,
                bytes,
                layout.interpreter,
                "InterpreterInfo",
                &mut unbacked,
            )
            .map_err(reject)?;
        let kind = if dispatch_table_rva.is_some() {
            InterfaceKind::Server
        } else {
            InterfaceKind::Client
        };
        let interface = Interface {
            rva,
            kind,
            length,
            interface_id,
            transfer_syntax,
            flags: le_u32(bytes, layout.flags),
            dispatch_table_rva,
            protseq_endpoint_rva,
            protseq_endpoints: Vec::new(),
            manager_epv_rva,
            interpreter_info_rva,
            relocations: RelocationBasis::Backed,
            dispatch: None,
            server_info: None,
            proxy_info: None,
            stub_descriptor: None,
            syntaxes: Vec::new(),
            procedures: Vec::new(),
        };
        Ok(Candidate {
            interface,
            unbacked,
            protseq_count,
        })
    }

    /// Follow a kept interface's nested structures.
    fn decode_nested(
        &self,
        interface: &mut Interface,
        limits: &RpcLimits,
        nested: Nested,
        diagnostics: &mut Vec<RpcDiagnostic>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let Nested {
            protseq_count,
            mut tally,
        } = nested;
        let protseq_count = protseq_count.min(MAX_PROTSEQ_ENDPOINTS) as usize;
        if let Some(rva) = interface.protseq_endpoint_rva
            && protseq_count != 0
        {
            if !self.spend(protseq_count * ENDPOINT_WORK_UNITS) {
                diagnostics.push(self.work_spent(rva));
            } else {
                let result = self.protseq_endpoints(rva, protseq_count);
                if let Some(endpoints) = self.accept(
                    rva,
                    StructureKind::ProtseqEndpoint,
                    result,
                    &mut tally,
                    diagnostics,
                ) {
                    interface.protseq_endpoints = endpoints;
                }
            }
        }
        let mut stub_descriptor_rva = None;
        let mut syntax_info = None;
        if let Some(rva) = interface.interpreter_info_rva {
            match interface.kind {
                InterfaceKind::Server => {
                    let result = self.server_info(rva);
                    interface.server_info = self.accept(
                        rva,
                        StructureKind::ServerInfo,
                        result,
                        &mut tally,
                        diagnostics,
                    );
                    if let Some(info) = interface.server_info {
                        stub_descriptor_rva = Some(info.stub_descriptor_rva);
                        syntax_info = info.syntax_info_rva.map(|rva| (rva, info.syntax_count));
                    }
                }
                InterfaceKind::Client => {
                    let result = self.proxy_info(rva);
                    interface.proxy_info = self.accept(
                        rva,
                        StructureKind::ProxyInfo,
                        result,
                        &mut tally,
                        diagnostics,
                    );
                    if let Some(info) = interface.proxy_info {
                        stub_descriptor_rva = Some(info.stub_descriptor_rva);
                        syntax_info = info.syntax_info_rva.map(|rva| (rva, info.syntax_count));
                    }
                }
            }
        }
        if let Some(rva) = stub_descriptor_rva {
            let result = self.stub_descriptor(rva, interface.rva);
            interface.stub_descriptor = self.accept(
                rva,
                StructureKind::StubDescriptor,
                result,
                &mut tally,
                diagnostics,
            );
        }
        if let Some((base, count)) = syntax_info {
            let size = self.syntax_info_size();
            for index in 0..count.min(MAX_SYNTAXES) as u32 {
                cancel.check()?;
                let Some(rva) = base.checked_add(index * size as u32) else {
                    break;
                };
                let result = self.syntax_info(rva, index);
                if let Some(info) = self.accept(
                    rva,
                    StructureKind::SyntaxInfo,
                    result,
                    &mut tally,
                    diagnostics,
                ) {
                    interface.syntaxes.push(info);
                }
            }
        }
        if let Some(rva) = interface.dispatch_table_rva {
            let result = self.dispatch_table(rva, limits.max_procedures);
            interface.dispatch = self.accept(
                rva,
                StructureKind::DispatchTable,
                result,
                &mut tally,
                diagnostics,
            );
        }
        if let Some(dispatch) = interface.dispatch {
            if dispatch.listed < dispatch.declared_count {
                diagnostics.push(RpcDiagnostic::BudgetHit {
                    which: Budget::Procedures {
                        declared: dispatch.declared_count,
                        listed: dispatch.listed,
                    },
                    rva: Some(dispatch.rva),
                });
            }
            self.procedures(interface, dispatch, limits, &mut tally, diagnostics, cancel)?;
        }
        interface.relocations = match self.relocations.state {
            RelocationState::Absent => RelocationBasis::Absent,
            _ if tally.unbacked != 0 => RelocationBasis::Truncated,
            _ => RelocationBasis::Backed,
        };
        Ok(())
    }

    fn protseq_endpoints(&self, rva: u32, count: usize) -> Decoded<Vec<ProtseqEndpoint>> {
        let width = self.width.bytes();
        let bytes = self.structure(rva, count * 2 * width)?;
        let mut unbacked = 0;
        let mut endpoints = Vec::with_capacity(count);
        for index in 0..count {
            let at = index * 2 * width;
            let protseq = self.pointer(rva, bytes, at, "RpcProtocolSequence", &mut unbacked)?;
            let endpoint = self.pointer(rva, bytes, at + width, "Endpoint", &mut unbacked)?;
            endpoints.push(ProtseqEndpoint {
                rva: rva + at as u32,
                protseq: protseq.and_then(|rva| self.string(rva)),
                endpoint: endpoint.and_then(|rva| self.string(rva)),
            });
        }
        Ok((endpoints, unbacked))
    }

    /// NUL-terminated printable ASCII of at most [`MAX_STRING_BYTES`].
    fn string(&self, rva: u32) -> Option<String> {
        let bytes = tail(self.raw, self.pe, rva, MAX_STRING_BYTES + 1)?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        let text = &bytes[..end];
        (!text.is_empty() && text.iter().all(|byte| (0x20..0x7f).contains(byte)))
            .then(|| String::from_utf8_lossy(text).into_owned())
    }

    fn server_info(&self, rva: u32) -> Decoded<ServerInfo> {
        let w = self.width.bytes();
        let bytes = self.structure(rva, 8 * w)?;
        let mut unbacked = 0;
        let stub_descriptor_rva = self.required(rva, bytes, 0, "pStubDesc", &mut unbacked)?;
        let routines_rva = self.required(rva, bytes, w, "DispatchTable", &mut unbacked)?;
        let proc_string_rva = self.required(rva, bytes, 2 * w, "ProcString", &mut unbacked)?;
        let format_offsets_rva =
            self.required(rva, bytes, 3 * w, "FmtStringOffset", &mut unbacked)?;
        let thunk_table_rva = self.pointer(rva, bytes, 4 * w, "ThunkTable", &mut unbacked)?;
        let transfer_syntax_rva =
            self.pointer(rva, bytes, 5 * w, "pTransferSyntax", &mut unbacked)?;
        let syntax_count = self.width.read(bytes, 6 * w);
        let syntax_info_rva = self.syntax_array(rva, bytes, 7 * w, syntax_count, &mut unbacked)?;
        Ok((
            ServerInfo {
                rva,
                stub_descriptor_rva,
                routines_rva,
                proc_string_rva,
                format_offsets_rva,
                thunk_table_rva,
                transfer_syntax_rva,
                syntax_count,
                syntax_info_rva,
            },
            unbacked,
        ))
    }

    fn proxy_info(&self, rva: u32) -> Decoded<ProxyInfo> {
        let w = self.width.bytes();
        let bytes = self.structure(rva, 6 * w)?;
        let mut unbacked = 0;
        let stub_descriptor_rva = self.required(rva, bytes, 0, "pStubDesc", &mut unbacked)?;
        let proc_string_rva = self.required(rva, bytes, w, "ProcFormatString", &mut unbacked)?;
        let format_offsets_rva =
            self.required(rva, bytes, 2 * w, "FormatStringOffset", &mut unbacked)?;
        let transfer_syntax_rva =
            self.pointer(rva, bytes, 3 * w, "pTransferSyntax", &mut unbacked)?;
        let syntax_count = self.width.read(bytes, 4 * w);
        let syntax_info_rva = self.syntax_array(rva, bytes, 5 * w, syntax_count, &mut unbacked)?;
        Ok((
            ProxyInfo {
                rva,
                stub_descriptor_rva,
                proc_string_rva,
                format_offsets_rva,
                transfer_syntax_rva,
                syntax_count,
                syntax_info_rva,
            },
            unbacked,
        ))
    }

    /// `pSyntaxInfo` with its `nCount` checked first.
    fn syntax_array(
        &self,
        rva: u32,
        bytes: &[u8],
        at: usize,
        count: u64,
        unbacked: &mut u32,
    ) -> Result<Option<u32>, RejectReason> {
        if count > MAX_SYNTAXES {
            return Err(RejectReason::CountTooLarge {
                field: "nCount".into(),
                count,
                limit: MAX_SYNTAXES,
            });
        }
        let array = self.pointer(rva, bytes, at, "pSyntaxInfo", unbacked)?;
        if count != 0 && array.is_none() {
            return Err(RejectReason::MissingPointer {
                field: "pSyntaxInfo".into(),
            });
        }
        Ok(array)
    }

    fn stub_descriptor(&self, rva: u32, interface_rva: u32) -> Decoded<StubDescriptor> {
        let w = self.width.bytes();
        // Nine pointers, fCheckBounds, Version, pMallocFreeStruct,
        // MIDLVersion.
        let version_at = 9 * w + 4;
        let midl_version_at = 9 * w + 8 + w;
        let bytes = self.structure(rva, midl_version_at + 4)?;
        let mut unbacked = 0;
        let described = self.pointer(rva, bytes, 0, "RpcInterfaceInformation", &mut unbacked)?;
        let format_types_rva = self.pointer(rva, bytes, 8 * w, "pFormatTypes", &mut unbacked)?;
        Ok((
            StubDescriptor {
                rva,
                interface_rva: described,
                links_interface: described == Some(interface_rva),
                format_types_rva,
                version: le_u32(bytes, version_at),
                midl_version: le_u32(bytes, midl_version_at),
            },
            unbacked,
        ))
    }

    fn syntax_info_size(&self) -> usize {
        self.width.after_syntax_id() + 7 * self.width.bytes()
    }

    fn syntax_info(&self, rva: u32, index: u32) -> Decoded<SyntaxInfo> {
        let w = self.width.bytes();
        let bytes = self.structure(rva, self.syntax_info_size())?;
        let id = SyntaxId::read(bytes, 0);
        let first = self.width.after_syntax_id();
        let mut unbacked = 0;
        let dispatch_table_rva = self.pointer(rva, bytes, first, "DispatchTable", &mut unbacked)?;
        let proc_string_rva = self.pointer(rva, bytes, first + w, "ProcString", &mut unbacked)?;
        let format_offsets_rva =
            self.pointer(rva, bytes, first + 2 * w, "FmtStringOffset", &mut unbacked)?;
        let type_string_rva =
            self.pointer(rva, bytes, first + 3 * w, "TypeString", &mut unbacked)?;
        Ok((
            SyntaxInfo {
                rva,
                index,
                id,
                syntax: Syntax::identify(&id),
                dispatch_table_rva,
                proc_string_rva,
                format_offsets_rva,
                type_string_rva,
            },
            unbacked,
        ))
    }

    fn dispatch_table(&self, rva: u32, max_procedures: usize) -> Decoded<DispatchTable> {
        let w = self.width.bytes();
        let bytes = self.structure(rva, 2 * w)?;
        let declared_count = le_u32(bytes, 0);
        let mut unbacked = 0;
        let entries_rva = self.pointer(rva, bytes, w, "DispatchTable", &mut unbacked)?;
        if declared_count != 0 && entries_rva.is_none() {
            return Err(RejectReason::MissingPointer {
                field: "DispatchTable".into(),
            });
        }
        let listed = declared_count.min(u32::try_from(max_procedures).unwrap_or(u32::MAX));
        Ok((
            DispatchTable {
                rva,
                declared_count,
                entries_rva,
                listed,
            },
            unbacked,
        ))
    }

    /// One pointer of an array of code pointers. A slot that does not map
    /// ends the array (`None` from here on); a bad value is rejected and
    /// gives `None` for that entry.
    fn array_entry(
        &self,
        array: u32,
        index: u32,
        structure: StructureKind,
        tally: &mut Tally,
        diagnostics: &mut Vec<RpcDiagnostic>,
        ended: &mut bool,
    ) -> Option<u32> {
        if *ended {
            return None;
        }
        let w = self.width.bytes() as u32;
        let slot = index
            .checked_mul(w)
            .and_then(|offset| array.checked_add(offset));
        let Some((slot, bytes)) = slot.and_then(|slot| Some((slot, self.bytes(slot, w as usize)?)))
        else {
            *ended = true;
            diagnostics.push(RpcDiagnostic::StructureRejected {
                rva: array.saturating_add(index.saturating_mul(w)),
                structure,
                reason: RejectReason::Unmapped { size: w },
            });
            return None;
        };
        let mut unbacked = 0;
        let result = self
            .pointer(slot, bytes, 0, "entry", &mut unbacked)
            .map(|target| (target, unbacked));
        self.accept(slot, structure, result, tally, diagnostics)
            .flatten()
    }

    fn procedures(
        &self,
        interface: &mut Interface,
        dispatch: DispatchTable,
        limits: &RpcLimits,
        tally: &mut Tally,
        diagnostics: &mut Vec<RpcDiagnostic>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let server_info = interface.server_info;
        let procedures_string =
            server_info.and_then(|info| format_string(self.raw, self.pe, info.proc_string_rva));
        let type_string_rva = interface
            .stub_descriptor
            .and_then(|stub| stub.format_types_rva)
            .or_else(|| {
                interface
                    .syntaxes
                    .iter()
                    .find(|info| info.syntax == Some(Syntax::Ndr20))
                    .and_then(|info| info.type_string_rva)
            });
        let types = type_string_rva.and_then(|rva| format_string(self.raw, self.pe, rva));
        let mut budget = VisitBudget::with_work(limits.ndr.max_offsets_visited, self.work.get());
        let (mut stubs_ended, mut routines_ended) = (false, false);
        interface
            .procedures
            .reserve((dispatch.listed as usize).min(budget.work_remaining()));
        for opnum in 0..dispatch.listed {
            cancel.check()?;
            if !budget.take_work() {
                break;
            }
            let stub_rva = dispatch.entries_rva.and_then(|array| {
                self.array_entry(
                    array,
                    opnum,
                    StructureKind::DispatchEntry,
                    tally,
                    diagnostics,
                    &mut stubs_ended,
                )
            });
            let Some(info) = server_info else {
                interface.procedures.push(Procedure {
                    opnum,
                    stub_rva,
                    routine_rva: None,
                    format_offset: None,
                    format: ProcedureFormat::Unavailable,
                });
                continue;
            };
            let routine_rva = self.array_entry(
                info.routines_rva,
                opnum,
                StructureKind::ServerRoutine,
                tally,
                diagnostics,
                &mut routines_ended,
            );
            if interface.transfer_syntax == Syntax::Ndr64 {
                interface.procedures.push(Procedure {
                    opnum,
                    stub_rva,
                    routine_rva,
                    format_offset: None,
                    format: ProcedureFormat::Ndr64Deferred,
                });
                continue;
            }
            let entry_rva = info.format_offsets_rva.checked_add(opnum * 2);
            let format_offset = entry_rva
                .and_then(|rva| self.bytes(rva, 2))
                .map(|bytes| le_u16(bytes, 0));
            let result = match (format_offset, procedures_string) {
                (None, _) => Err(NdrError::OffsetEntryUnmapped {
                    rva: entry_rva.unwrap_or(u32::MAX),
                }),
                (Some(offset), None) => Err(NdrError::OffsetOutOfRange {
                    offset: u32::from(offset),
                    len: 0,
                }),
                (Some(offset), Some(string)) => ndr::decode_procedure(
                    string,
                    types,
                    offset,
                    Some(opnum),
                    self.width,
                    &limits.ndr,
                    &mut budget,
                ),
            };
            let format = match result {
                Ok(procedure) => {
                    for (_, stop) in procedure.stops() {
                        if let TypeStop::Format {
                            string,
                            code,
                            offset,
                        } = *stop
                        {
                            let view = match string {
                                FormatStringKind::Procedure => procedures_string,
                                FormatStringKind::Type => types,
                            };
                            diagnostics.push(RpcDiagnostic::FormatUnsupported {
                                interface_rva: interface.rva,
                                opnum,
                                string,
                                code,
                                offset,
                                rva: view.and_then(|view| view.rva_at(offset as usize)),
                            });
                        }
                    }
                    ProcedureFormat::Decoded { procedure }
                }
                Err(error) => {
                    if let NdrError::FormatUnsupported { code, offset } = error {
                        diagnostics.push(RpcDiagnostic::FormatUnsupported {
                            interface_rva: interface.rva,
                            opnum,
                            string: FormatStringKind::Procedure,
                            code,
                            offset,
                            rva: procedures_string.and_then(|view| view.rva_at(offset as usize)),
                        });
                    }
                    ProcedureFormat::Failed { error }
                }
            };
            interface.procedures.push(Procedure {
                opnum,
                stub_rva,
                routine_rva,
                format_offset,
                format,
            });
        }
        self.work.set(budget.work_remaining());
        if budget.exhausted() {
            diagnostics.push(RpcDiagnostic::BudgetHit {
                which: Budget::FormatOffsetsVisited {
                    limit: limits.ndr.max_offsets_visited as u32,
                },
                rva: Some(interface.rva),
            });
        }
        if budget.work_exhausted() {
            diagnostics.push(self.work_spent(interface.rva));
        }
        Ok(())
    }
}

fn le_u16(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at.saturating_add(2))
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at.saturating_add(4))
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at.saturating_add(8))
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map_or(0, u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::ndr::{BaseType, ParamType, PointerKind};
    use super::*;
    use crate::test_pe_builder::{CODE, DATA, DIR_BASE_RELOCATION, PeBuilder, RDATA};
    use std::ops::Range;

    const RDATA_SIZE: usize = 0x1000;
    const TEXT_SIZE: usize = 0x200;
    // Structure offsets inside `.rdata`.
    const IFACE: usize = 0x000;
    const DISPATCH: usize = 0x080;
    const STUBS: usize = 0x0a0;
    const ROUTINES: usize = 0x0e0;
    const INFO: usize = 0x140;
    const STUB_DESC: usize = 0x180;
    const PROCS: usize = 0x200;
    const OFFSETS: usize = 0x300;
    const TYPES: usize = 0x340;
    const XFER: usize = 0x3a0;
    const SYNTAX_INFO: usize = 0x3c0;
    const PROTSEQ: usize = 0x480;
    const PROTSEQ_NAME: usize = 0x4a0;
    const ENDPOINT_NAME: usize = 0x4b0;
    const STRAY: usize = 0x500;
    const PROCEDURES: u32 = 3;
    const FLAGS: u32 = 0x0400_0000;
    const INTERFACE_GUID: Guid =
        Guid::from_fields(0x1234_5678, 0x9abc, 0xdef0, [1, 2, 3, 4, 5, 6, 7, 8]);

    /// Type string: 0 `FC_RP [simple] FC_C_WSTRING`; 4 and 8 two unique
    /// pointers pointing at each other; 12 `FC_UP [simple] FC_LONG`; 16
    /// `FC_FP` to 20, `FC_RP [simple] FC_HYPER`; 24 `FC_UP` far outside.
    const TYPE_STRING: [u8; 28] = [
        0x11, 0x08, 0x25, 0x5c, 0x12, 0x00, 0x02, 0x00, 0x12, 0x00, 0xfa, 0xff, 0x12, 0x08, 0x08,
        0x5c, 0x14, 0x00, 0x02, 0x00, 0x11, 0x08, 0x0b, 0x5c, 0x12, 0x00, 0xff, 0x7f,
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Relocs {
        Full,
        /// Leave out the slot at this `.rdata` offset.
        Omit(usize),
        Absent,
        /// 8,200 absolute entries first, so the reader stops at its
        /// 8,192-slot cap before any real slot.
        Capped,
    }

    #[derive(Debug, Clone, Copy)]
    struct Spec {
        width: PointerWidth,
        client: bool,
        ndr64: bool,
        relocations: Relocs,
        stray: bool,
        dispatch_count: u32,
        bad_offset: bool,
    }

    impl Spec {
        fn server(width: PointerWidth) -> Self {
            Self {
                width,
                client: false,
                ndr64: width == PointerWidth::Bits64,
                relocations: Relocs::Full,
                stray: false,
                dispatch_count: PROCEDURES,
                bad_offset: false,
            }
        }
    }

    struct Fixture {
        bytes: Vec<u8>,
        rdata: u32,
        text: u32,
        rdata_file: usize,
    }

    impl Fixture {
        fn at(&self, offset: usize) -> u32 {
            self.rdata + offset as u32
        }

        fn mutated(&self, offset: usize, mask: u8) -> Vec<u8> {
            let mut bytes = self.bytes.clone();
            bytes[self.rdata_file + offset] ^= mask;
            bytes
        }
    }

    /// `.rdata` contents with every pointer slot recorded.
    struct Writer {
        bytes: Vec<u8>,
        rdata: u32,
        base: u64,
        width: PointerWidth,
        slots: Vec<u32>,
    }

    impl Writer {
        fn put(&mut self, at: usize, data: &[u8]) {
            self.bytes[at..at + data.len()].copy_from_slice(data);
        }

        fn u16(&mut self, at: usize, value: u16) {
            self.put(at, &value.to_le_bytes());
        }

        fn u32(&mut self, at: usize, value: u32) {
            self.put(at, &value.to_le_bytes());
        }

        fn word(&mut self, at: usize, value: u64) {
            let width = self.width.bytes();
            self.put(at, &value.to_le_bytes()[..width]);
        }

        fn ptr(&mut self, at: usize, rva: u32) {
            self.word(at, self.base + u64::from(rva));
            self.slots.push(self.rdata + at as u32);
        }

        fn local(&mut self, at: usize, offset: usize) {
            self.ptr(at, self.rdata + offset as u32);
        }

        fn syntax(&mut self, at: usize, guid: Guid, major: u16, minor: u16) {
            self.put(at, &guid.to_bytes());
            self.u16(at + 16, major);
            self.u16(at + 18, minor);
        }
    }

    /// An Oi2 header with an explicit primitive handle, RPC flags, and the
    /// extension size MIDL writes for the width.
    fn header(width: PointerWidth, proc_num: u16, params: u8) -> Vec<u8> {
        let stack: u16 = match width {
            PointerWidth::Bits32 => 0x10,
            PointerWidth::Bits64 => 0x20,
        };
        let mut bytes = vec![0x00, 0x48, 0, 0, 0, 0];
        bytes.extend_from_slice(&proc_num.to_le_bytes());
        bytes.extend_from_slice(&stack.to_le_bytes());
        bytes.extend_from_slice(&[0x32, 0x00, 0x00, 0x00]);
        bytes.extend_from_slice(&8u16.to_le_bytes());
        bytes.extend_from_slice(&0x24u16.to_le_bytes());
        bytes.extend_from_slice(&[0x44, params]);
        match width {
            PointerWidth::Bits32 => bytes.extend_from_slice(&[8, 1, 0, 0, 0, 0, 0, 0]),
            PointerWidth::Bits64 => bytes.extend_from_slice(&[10, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
        }
        bytes
    }

    fn param(attributes: u16, stack: u16, last: [u8; 2]) -> [u8; 6] {
        let [a0, a1] = attributes.to_le_bytes();
        let [s0, s1] = stack.to_le_bytes();
        [a0, a1, s0, s1, last[0], last[1]]
    }

    /// Opnum 0: three base-type `long`s; 1: a `[string] wchar_t*`; 2: a
    /// cyclic pointer, a unique pointer to `long`, an out-of-range offset.
    fn procedures(width: PointerWidth) -> (Vec<u8>, [u16; 3]) {
        let slot = width.bytes() as u16;
        let mut string = header(width, 0, 3);
        string.extend_from_slice(&param(0x0048, slot, [0x08, 0]));
        string.extend_from_slice(&param(0x2150, 2 * slot, [0x08, 0]));
        string.extend_from_slice(&param(0x0070, 3 * slot, [0x08, 0]));
        let second = string.len() as u16;
        string.extend(header(width, 1, 1));
        string.extend_from_slice(&param(0x010b, slot, 0u16.to_le_bytes()));
        let third = string.len() as u16;
        string.extend(header(width, 2, 3));
        string.extend_from_slice(&param(0x000b, slot, 4u16.to_le_bytes()));
        string.extend_from_slice(&param(0x000b, 2 * slot, 12u16.to_le_bytes()));
        string.extend_from_slice(&param(0x000b, 3 * slot, 24u16.to_le_bytes()));
        (string, [0, second, third])
    }

    fn relocation_blocks(slots: &[u32], kind: u8, capped: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if capped {
            const ABSOLUTE: usize = 8_200;
            out.extend_from_slice(&0x1000u32.to_le_bytes());
            out.extend_from_slice(&((8 + 2 * ABSOLUTE) as u32).to_le_bytes());
            out.resize(out.len() + 2 * ABSOLUTE, 0);
        }
        let mut pages: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
        for &slot in slots {
            pages
                .entry(slot & !0xfff)
                .or_default()
                .push((u16::from(kind) << 12) | (slot & 0xfff) as u16);
        }
        for (page, mut entries) in pages {
            if entries.len() % 2 == 1 {
                entries.push(0);
            }
            out.extend_from_slice(&page.to_le_bytes());
            out.extend_from_slice(&((8 + 2 * entries.len()) as u32).to_le_bytes());
            for entry in entries {
                out.extend_from_slice(&entry.to_le_bytes());
            }
        }
        out
    }

    fn build(spec: Spec) -> Fixture {
        let width = spec.width;
        let w = width.bytes();
        let (mut builder, base) = match width {
            PointerWidth::Bits32 => (PeBuilder::pe32(), 0x40_0000u64),
            PointerWidth::Bits64 => (PeBuilder::pe32_plus(), 0x1_4000_0000u64),
        };
        let text = builder.section(".text", &[0xc3; TEXT_SIZE], CODE);
        let rdata = builder.section(".rdata", &[0; RDATA_SIZE], RDATA);
        builder.entry(text, 0);
        let text_rva = builder.section_rva(text);
        let rdata_rva = builder.section_rva(rdata);
        let mut out = Writer {
            bytes: vec![0; RDATA_SIZE],
            rdata: rdata_rva,
            base,
            width,
            slots: Vec::new(),
        };
        let layout = InterfaceLayout::of(width);
        out.u32(IFACE, layout.size as u32);
        out.syntax(IFACE + 4, INTERFACE_GUID, 1, 0);
        out.syntax(IFACE + 24, NDR20_TRANSFER_SYNTAX, 2, 0);
        if !spec.client {
            out.local(IFACE + layout.dispatch, DISPATCH);
        }
        out.u32(IFACE + layout.protseq_count, 1);
        out.local(IFACE + layout.protseq, PROTSEQ);
        out.local(IFACE + layout.interpreter, INFO);
        out.u32(IFACE + layout.flags, FLAGS);

        out.u32(DISPATCH, spec.dispatch_count);
        out.local(DISPATCH + w, STUBS);
        for index in 0..PROCEDURES as usize {
            out.ptr(STUBS + index * w, text_rva);
            out.ptr(ROUTINES + index * w, text_rva + 0x10 * (index as u32 + 1));
        }

        let syntax_count: u64 = if spec.ndr64 { 2 } else { 1 };
        out.local(INFO, STUB_DESC);
        if spec.client {
            out.local(INFO + w, PROCS);
            out.local(INFO + 2 * w, OFFSETS);
            out.local(INFO + 3 * w, XFER);
            out.word(INFO + 4 * w, syntax_count);
            out.local(INFO + 5 * w, SYNTAX_INFO);
        } else {
            out.local(INFO + w, ROUTINES);
            out.local(INFO + 2 * w, PROCS);
            out.local(INFO + 3 * w, OFFSETS);
            out.local(INFO + 5 * w, XFER);
            out.word(INFO + 6 * w, syntax_count);
            out.local(INFO + 7 * w, SYNTAX_INFO);
        }

        out.local(STUB_DESC, IFACE);
        out.ptr(STUB_DESC + w, text_rva + 0x80);
        out.ptr(STUB_DESC + 2 * w, text_rva + 0x90);
        out.local(STUB_DESC + 8 * w, TYPES);
        out.u32(STUB_DESC + 9 * w + 4, 0x0005_0002);
        out.u32(STUB_DESC + 10 * w + 8, 0x0801_0274);

        let (string, offsets) = procedures(width);
        out.put(PROCS, &string);
        for (index, offset) in offsets.into_iter().enumerate() {
            out.u16(OFFSETS + 2 * index, offset);
        }
        if spec.bad_offset {
            out.u16(OFFSETS + 4, 0xf000);
        }
        out.put(TYPES, &TYPE_STRING);
        out.syntax(XFER, NDR20_TRANSFER_SYNTAX, 2, 0);

        let first = width.after_syntax_id();
        for index in 0..syntax_count as usize {
            let at = SYNTAX_INFO + index * (first + 7 * w);
            if index == 0 {
                out.syntax(at, NDR20_TRANSFER_SYNTAX, 2, 0);
            } else {
                out.syntax(at, NDR64_TRANSFER_SYNTAX, 1, 0);
            }
            out.local(at + first, DISPATCH);
            out.local(at + first + w, PROCS);
            out.local(at + first + 2 * w, OFFSETS);
            out.local(at + first + 3 * w, TYPES);
        }

        out.local(PROTSEQ, PROTSEQ_NAME);
        out.local(PROTSEQ + w, ENDPOINT_NAME);
        out.put(PROTSEQ_NAME, b"ncalrpc\0");
        out.put(ENDPOINT_NAME, b"fixture_endpoint\0");
        if spec.stray {
            out.u32(STRAY, 0x1234);
            out.syntax(STRAY + 24, NDR20_TRANSFER_SYNTAX, 2, 0);
        }

        let kind = match width {
            PointerWidth::Bits32 => IMAGE_REL_BASED_HIGHLOW,
            PointerWidth::Bits64 => IMAGE_REL_BASED_DIR64,
        };
        let mut slots = out.slots.clone();
        if let Relocs::Omit(offset) = spec.relocations {
            let omitted = rdata_rva + offset as u32;
            assert!(slots.contains(&omitted), "no pointer slot at {offset:#x}");
            slots.retain(|&slot| slot != omitted);
        }
        if spec.relocations != Relocs::Absent {
            let blocks = relocation_blocks(&slots, kind, spec.relocations == Relocs::Capped);
            let reloc = builder.section(".reloc", &blocks, RDATA);
            builder.directory(DIR_BASE_RELOCATION, reloc, 0, blocks.len() as u32);
        }
        let mut built = builder.build();
        built.patch(rdata_rva, &out.bytes);
        let rdata_file = built.file_offset(rdata_rva, RDATA_SIZE).unwrap();
        Fixture {
            bytes: built.bytes,
            rdata: rdata_rva,
            text: text_rva,
            rdata_file,
        }
    }

    fn scan_bytes(bytes: &[u8], limits: &RpcLimits) -> RpcScan {
        let pe = crate::pe::parse_bytes(bytes);
        let metadata = crate::pe::metadata::inspect(bytes, &pe, Cancellation::NEVER).unwrap();
        scan(bytes, &pe, &metadata, limits, Cancellation::NEVER).unwrap()
    }

    fn scan_default(bytes: &[u8]) -> RpcScan {
        scan_bytes(bytes, &RpcLimits::default())
    }

    fn json(scan: &RpcScan) -> String {
        serde_json::to_string(scan).unwrap()
    }

    fn decoded(procedure: &Procedure) -> &ndr::Procedure {
        match &procedure.format {
            ProcedureFormat::Decoded { procedure } => procedure,
            other => panic!("opnum {} did not decode: {other:?}", procedure.opnum),
        }
    }

    fn rejections(scan: &RpcScan) -> Vec<&RpcDiagnostic> {
        scan.diagnostics
            .iter()
            .filter(|diagnostic| matches!(diagnostic, RpcDiagnostic::StructureRejected { .. }))
            .collect()
    }

    fn long() -> ParamType {
        ParamType::Base {
            base: BaseType::Long,
        }
    }

    /// Everything a well-formed server fixture must decode to.
    fn assert_server(fixture: &Fixture, scan: &RpcScan, width: PointerWidth) {
        let w = width.bytes();
        assert_eq!(scan.width, Some(width));
        assert_eq!(scan.relocations, RelocationState::Complete);
        assert!(scan.complete);
        assert_eq!(scan.interfaces.len(), 1);
        let interface = &scan.interfaces[0];
        let iface = fixture.at(IFACE);
        assert_eq!(interface.rva, iface);
        assert_eq!(interface.kind, InterfaceKind::Server);
        assert_eq!(interface.length, width.interface_size());
        assert_eq!(
            interface.interface_id,
            SyntaxId {
                guid: INTERFACE_GUID,
                major: 1,
                minor: 0
            }
        );
        assert_eq!(interface.transfer_syntax, Syntax::Ndr20);
        assert_eq!(interface.flags, FLAGS);
        assert_eq!(interface.dispatch_table_rva, Some(fixture.at(DISPATCH)));
        assert_eq!(interface.interpreter_info_rva, Some(fixture.at(INFO)));
        assert_eq!(interface.manager_epv_rva, None);
        assert_eq!(interface.relocations, RelocationBasis::Backed);
        assert_eq!(
            interface.protseq_endpoints,
            vec![ProtseqEndpoint {
                rva: fixture.at(PROTSEQ),
                protseq: Some("ncalrpc".into()),
                endpoint: Some("fixture_endpoint".into()),
            }]
        );
        assert_eq!(
            interface.dispatch,
            Some(DispatchTable {
                rva: fixture.at(DISPATCH),
                declared_count: PROCEDURES,
                entries_rva: Some(fixture.at(STUBS)),
                listed: PROCEDURES,
            })
        );
        let syntax_count = if width == PointerWidth::Bits64 { 2 } else { 1 };
        assert_eq!(
            interface.server_info,
            Some(ServerInfo {
                rva: fixture.at(INFO),
                stub_descriptor_rva: fixture.at(STUB_DESC),
                routines_rva: fixture.at(ROUTINES),
                proc_string_rva: fixture.at(PROCS),
                format_offsets_rva: fixture.at(OFFSETS),
                thunk_table_rva: None,
                transfer_syntax_rva: Some(fixture.at(XFER)),
                syntax_count,
                syntax_info_rva: Some(fixture.at(SYNTAX_INFO)),
            })
        );
        assert_eq!(
            interface.stub_descriptor,
            Some(StubDescriptor {
                rva: fixture.at(STUB_DESC),
                interface_rva: Some(iface),
                links_interface: true,
                format_types_rva: Some(fixture.at(TYPES)),
                version: 0x0005_0002,
                midl_version: 0x0801_0274,
            })
        );
        let entry_size = width.after_syntax_id() + 7 * w;
        let syntaxes: Vec<_> = interface
            .syntaxes
            .iter()
            .map(|info| (info.rva, info.index, info.syntax, info.type_string_rva))
            .collect();
        let mut expected = vec![(
            fixture.at(SYNTAX_INFO),
            0,
            Some(Syntax::Ndr20),
            Some(fixture.at(TYPES)),
        )];
        if syntax_count == 2 {
            expected.push((
                fixture.at(SYNTAX_INFO + entry_size),
                1,
                Some(Syntax::Ndr64),
                Some(fixture.at(TYPES)),
            ));
        }
        assert_eq!(syntaxes, expected);

        let (_, offsets) = procedures(width);
        let procedures = &interface.procedures;
        assert_eq!(procedures.len(), PROCEDURES as usize);
        for (opnum, procedure) in procedures.iter().enumerate() {
            assert_eq!(procedure.opnum, opnum as u32);
            assert_eq!(procedure.stub_rva, Some(fixture.text));
            assert_eq!(
                procedure.routine_rva,
                Some(fixture.text + 0x10 * (opnum as u32 + 1))
            );
            assert_eq!(procedure.format_offset, Some(offsets[opnum]));
            assert_eq!(decoded(procedure).header.proc_num, opnum as u16);
        }
        let first = decoded(&procedures[0]);
        let stack = if width == PointerWidth::Bits64 {
            0x20
        } else {
            0x10
        };
        assert_eq!(first.header.stack_size, stack);
        assert_eq!(
            first.header.extension.as_ref().unwrap().float_double_mask,
            (width == PointerWidth::Bits64).then_some(0)
        );
        let kinds: Vec<_> = first
            .params
            .iter()
            .map(|param| param.kind.clone())
            .collect();
        assert_eq!(kinds, vec![long(), long(), long()]);
        assert_eq!(first.params[1].stack_offset, 2 * w as u16);
        assert!(first.params[1].is_simple_ref && first.params[2].is_return);
        assert_eq!(
            decoded(&procedures[1]).params[0].kind,
            ParamType::Unsupported {
                type_offset: Some(0),
                stop: TypeStop::Format {
                    string: FormatStringKind::Type,
                    code: 0x25,
                    offset: 2
                }
            }
        );
        let third: Vec<_> = decoded(&procedures[2])
            .params
            .iter()
            .map(|param| param.kind.clone())
            .collect();
        assert_eq!(
            third,
            vec![
                ParamType::Unsupported {
                    type_offset: Some(4),
                    stop: TypeStop::Cycle { offset: 4 }
                },
                ParamType::Pointer {
                    pointers: vec![PointerKind::Unique],
                    pointee: BaseType::Long
                },
                ParamType::Unsupported {
                    type_offset: Some(24),
                    stop: TypeStop::OutOfRange {
                        offset: 26 + 0x7fff,
                        len: (RDATA_SIZE - TYPES) as u32
                    }
                },
            ]
        );

        let mut anchors = vec![
            Anchor {
                rva: fixture.at(IFACE + 24),
                syntax: Syntax::Ndr20,
                role: AnchorRole::InterfaceTransferSyntax {
                    interface_rva: iface,
                },
            },
            Anchor {
                rva: fixture.at(XFER),
                syntax: Syntax::Ndr20,
                role: AnchorRole::TransferSyntaxReference {
                    interface_rva: iface,
                },
            },
            Anchor {
                rva: fixture.at(SYNTAX_INFO),
                syntax: Syntax::Ndr20,
                role: AnchorRole::SyntaxInfo {
                    interface_rva: iface,
                    index: 0,
                },
            },
        ];
        if syntax_count == 2 {
            anchors.push(Anchor {
                rva: fixture.at(SYNTAX_INFO + entry_size),
                syntax: Syntax::Ndr64,
                role: AnchorRole::SyntaxInfo {
                    interface_rva: iface,
                    index: 1,
                },
            });
        }
        assert_eq!(scan.anchors, anchors);
        assert_eq!(
            scan.diagnostics,
            vec![RpcDiagnostic::FormatUnsupported {
                interface_rva: iface,
                opnum: 1,
                string: FormatStringKind::Type,
                code: 0x25,
                offset: 2,
                rva: Some(fixture.at(TYPES) + 2),
            }]
        );
        assert_eq!(interface.claim(true), Claim::ProvedByStructure);
        assert_eq!(
            interface.claim(false),
            Claim::Heuristic {
                reasons: vec![HeuristicReason::AnchorOnly]
            }
        );
    }

    #[test]
    fn x64_server_interface_decodes() {
        let fixture = build(Spec::server(PointerWidth::Bits64));
        assert_server(
            &fixture,
            &scan_default(&fixture.bytes),
            PointerWidth::Bits64,
        );
    }

    #[test]
    fn x86_server_interface_decodes() {
        let fixture = build(Spec::server(PointerWidth::Bits32));
        assert_server(
            &fixture,
            &scan_default(&fixture.bytes),
            PointerWidth::Bits32,
        );
    }

    #[test]
    fn client_interface_reads_proxy_info() {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            let fixture = build(Spec {
                client: true,
                ..Spec::server(width)
            });
            let scan = scan_default(&fixture.bytes);
            assert_eq!(scan.interfaces.len(), 1, "{width:?}");
            let interface = &scan.interfaces[0];
            assert_eq!(interface.kind, InterfaceKind::Client);
            assert_eq!(interface.dispatch, None);
            assert_eq!(interface.server_info, None);
            assert_eq!(
                interface.proxy_info,
                Some(ProxyInfo {
                    rva: fixture.at(INFO),
                    stub_descriptor_rva: fixture.at(STUB_DESC),
                    proc_string_rva: fixture.at(PROCS),
                    format_offsets_rva: fixture.at(OFFSETS),
                    transfer_syntax_rva: Some(fixture.at(XFER)),
                    syntax_count: if width == PointerWidth::Bits64 { 2 } else { 1 },
                    syntax_info_rva: Some(fixture.at(SYNTAX_INFO)),
                })
            );
            assert!(interface.stub_descriptor.unwrap().links_interface);
            assert!(interface.procedures.is_empty());
            assert!(rejections(&scan).is_empty());
            assert!(
                scan.anchors
                    .iter()
                    .all(|anchor| anchor.role != AnchorRole::Rejected)
            );
        }
    }

    #[test]
    fn wrong_length_unknown_syntax_and_stray_copies_are_rejected() {
        let fixture = build(Spec::server(PointerWidth::Bits64));
        let iface = fixture.at(IFACE);
        let scan = scan_default(&fixture.mutated(IFACE, 0x60 ^ 0x50));
        assert!(scan.interfaces.is_empty());
        assert_eq!(
            rejections(&scan)[0],
            &RpcDiagnostic::StructureRejected {
                rva: iface,
                structure: StructureKind::Interface,
                reason: RejectReason::Length {
                    found: 0x50,
                    expected: 0x60
                },
            }
        );
        // Without the interface, its syntax identifiers are rejected hits.
        assert_eq!(rejections(&scan).len(), 4);
        assert!(
            scan.anchors
                .iter()
                .all(|anchor| anchor.role == AnchorRole::Rejected)
        );

        let scan = scan_default(&fixture.mutated(IFACE + 42, 1));
        assert_eq!(
            rejections(&scan)[0],
            &RpcDiagnostic::StructureRejected {
                rva: iface,
                structure: StructureKind::Interface,
                reason: RejectReason::UnknownSyntax {
                    syntax: SyntaxId {
                        guid: NDR20_TRANSFER_SYNTAX,
                        major: 2,
                        minor: 1
                    }
                },
            }
        );

        let fixture = build(Spec {
            stray: true,
            ..Spec::server(PointerWidth::Bits64)
        });
        let scan = scan_default(&fixture.bytes);
        assert_eq!(scan.interfaces.len(), 1);
        assert_eq!(
            rejections(&scan),
            vec![&RpcDiagnostic::StructureRejected {
                rva: fixture.at(STRAY),
                structure: StructureKind::Interface,
                reason: RejectReason::Length {
                    found: 0x1234,
                    expected: 0x60
                },
            }]
        );
        assert!(scan.anchors.contains(&Anchor {
            rva: fixture.at(STRAY + 24),
            syntax: Syntax::Ndr20,
            role: AnchorRole::Rejected,
        }));
    }

    #[test]
    fn unrelocated_pointers_reject_with_a_complete_list() {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            let layout = InterfaceLayout::of(width);
            let w = width.bytes();
            let fixture = build(Spec {
                relocations: Relocs::Omit(IFACE + layout.interpreter),
                ..Spec::server(width)
            });
            let scan = scan_default(&fixture.bytes);
            assert_eq!(scan.relocations, RelocationState::Complete);
            assert!(scan.interfaces.is_empty(), "{width:?}");
            assert_eq!(
                rejections(&scan)[0],
                &RpcDiagnostic::StructureRejected {
                    rva: fixture.at(IFACE),
                    structure: StructureKind::Interface,
                    reason: RejectReason::PointerUnrelocated {
                        field: "InterpreterInfo".into(),
                        slot_rva: fixture.at(IFACE + layout.interpreter),
                    },
                }
            );

            // A nested structure's gap rejects only that structure.
            let fixture = build(Spec {
                relocations: Relocs::Omit(INFO + 2 * w),
                ..Spec::server(width)
            });
            let scan = scan_default(&fixture.bytes);
            assert_eq!(scan.interfaces.len(), 1);
            let interface = &scan.interfaces[0];
            assert_eq!(interface.server_info, None);
            let rejected = rejections(&scan);
            assert_eq!(
                rejected[0],
                &RpcDiagnostic::StructureRejected {
                    rva: fixture.at(INFO),
                    structure: StructureKind::ServerInfo,
                    reason: RejectReason::PointerUnrelocated {
                        field: "ProcString".into(),
                        slot_rva: fixture.at(INFO + 2 * w),
                    },
                }
            );
            // No kept structure references the transfer-syntax copy or the
            // syntax infos any more, so those hits are rejected candidates.
            let syntaxes = if width == PointerWidth::Bits64 { 2 } else { 1 };
            assert_eq!(rejected.len(), 2 + syntaxes);
            assert!(rejected[1..].iter().all(|diagnostic| matches!(
                diagnostic,
                RpcDiagnostic::StructureRejected {
                    structure: StructureKind::Interface,
                    ..
                }
            )));
            assert_eq!(interface.procedures.len(), PROCEDURES as usize);
            assert!(interface.procedures.iter().all(|procedure| {
                procedure.format == ProcedureFormat::Unavailable && procedure.routine_rva.is_none()
            }));
        }
    }

    #[test]
    fn no_relocation_directory_is_heuristic() {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            let fixture = build(Spec {
                relocations: Relocs::Absent,
                ..Spec::server(width)
            });
            let scan = scan_default(&fixture.bytes);
            assert_eq!(scan.relocations, RelocationState::Absent);
            assert_eq!(scan.interfaces.len(), 1);
            let interface = &scan.interfaces[0];
            assert_eq!(interface.relocations, RelocationBasis::Absent);
            assert_eq!(interface.procedures.len(), PROCEDURES as usize);
            assert!(rejections(&scan).is_empty());
            assert_eq!(
                interface.claim(true),
                Claim::Heuristic {
                    reasons: vec![HeuristicReason::NoRelocations]
                }
            );
        }
    }

    #[test]
    fn capped_relocation_list_gives_relocations_truncated_not_a_rejection() {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            let fixture = build(Spec {
                relocations: Relocs::Capped,
                ..Spec::server(width)
            });
            let scan = scan_default(&fixture.bytes);
            assert_eq!(
                scan.relocations,
                RelocationState::Truncated {
                    cause: TruncationCause::SlotCap
                }
            );
            assert!(rejections(&scan).is_empty(), "{:?}", scan.diagnostics);
            assert_eq!(scan.interfaces.len(), 1, "{width:?}");
            let interface = &scan.interfaces[0];
            assert_eq!(interface.relocations, RelocationBasis::Truncated);
            // DispatchTable, RpcProtseqEndpoint, and InterpreterInfo.
            assert_eq!(
                scan.diagnostics[0],
                RpcDiagnostic::RelocationsTruncated {
                    rva: fixture.at(IFACE),
                    structure: StructureKind::Interface,
                    unbacked_slots: 3,
                    cause: TruncationCause::SlotCap,
                }
            );
            let truncated = scan
                .diagnostics
                .iter()
                .filter(|diagnostic| {
                    matches!(diagnostic, RpcDiagnostic::RelocationsTruncated { .. })
                })
                .count();
            // Interface, protseq array, server info, stub descriptor, the
            // syntax infos, the dispatch table, and 3 + 3 array entries.
            let syntaxes = if width == PointerWidth::Bits64 { 2 } else { 1 };
            assert_eq!(truncated, 5 + syntaxes + 6);
            assert_eq!(interface.procedures.len(), PROCEDURES as usize);
            decoded(&interface.procedures[0]);
            assert_eq!(
                interface.claim(true),
                Claim::Heuristic {
                    reasons: vec![HeuristicReason::RelocationsTruncated]
                }
            );
            assert_eq!(
                interface.claim(false),
                Claim::Heuristic {
                    reasons: vec![
                        HeuristicReason::AnchorOnly,
                        HeuristicReason::RelocationsTruncated
                    ]
                }
            );
        }
    }

    #[test]
    fn procedure_count_past_the_cap_is_reported() {
        let fixture = build(Spec::server(PointerWidth::Bits64));
        let limits = RpcLimits::new(DEFAULT_MAX_INTERFACES, 2, NdrLimits::default());
        let scan = scan_bytes(&fixture.bytes, &limits);
        let interface = &scan.interfaces[0];
        assert_eq!(interface.procedures.len(), 2);
        assert_eq!(interface.dispatch.unwrap().listed, 2);
        assert!(scan.diagnostics.contains(&RpcDiagnostic::BudgetHit {
            which: Budget::Procedures {
                declared: 3,
                listed: 2
            },
            rva: Some(fixture.at(DISPATCH)),
        }));
        assert!(!scan.complete);

        // A hostile count lists at most the budget and never panics.
        let fixture = build(Spec {
            dispatch_count: u32::MAX,
            ..Spec::server(PointerWidth::Bits64)
        });
        let scan = scan_default(&fixture.bytes);
        let interface = &scan.interfaces[0];
        assert_eq!(interface.procedures.len(), DEFAULT_MAX_PROCEDURES);
        assert!(scan.diagnostics.contains(&RpcDiagnostic::BudgetHit {
            which: Budget::Procedures {
                declared: u32::MAX,
                listed: DEFAULT_MAX_PROCEDURES as u32
            },
            rva: Some(fixture.at(DISPATCH)),
        }));
        let clamped = RpcLimits::new(100_000, 100_000, NdrLimits::new(1 << 20, 99, 1 << 20));
        assert_eq!(
            (clamped.max_interfaces, clamped.max_procedures),
            (MAX_INTERFACES_CAP, MAX_PROCEDURES_CAP)
        );
        assert_eq!(clamped.ndr, NdrLimits::default());
    }

    #[test]
    fn out_of_range_format_offset_fails_only_that_procedure() {
        let fixture = build(Spec {
            bad_offset: true,
            ..Spec::server(PointerWidth::Bits64)
        });
        let scan = scan_default(&fixture.bytes);
        let procedures = &scan.interfaces[0].procedures;
        decoded(&procedures[0]);
        decoded(&procedures[1]);
        assert_eq!(procedures[2].format_offset, Some(0xf000));
        assert_eq!(
            procedures[2].format,
            ProcedureFormat::Failed {
                error: NdrError::OffsetOutOfRange {
                    offset: 0xf000,
                    len: (RDATA_SIZE - PROCS) as u32
                }
            }
        );
    }

    /// Flip each byte of a structure: padding must not change the scan, and
    /// every other byte must.
    fn assert_bytes_checked(fixture: &Fixture, start: usize, len: usize, padding: &[Range<usize>]) {
        let baseline = json(&scan_default(&fixture.bytes));
        for at in 0..len {
            let mutated = json(&scan_default(&fixture.mutated(start + at, 0xff)));
            if padding.iter().any(|range| range.contains(&at)) {
                assert_eq!(
                    mutated, baseline,
                    "padding byte {start:#x}+{at:#x} was read"
                );
            } else {
                assert_ne!(mutated, baseline, "byte {start:#x}+{at:#x} is not checked");
            }
        }
    }

    #[test]
    fn every_header_byte_is_checked() {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            let fixture = build(Spec::server(width));
            let w = width.bytes();
            let layout = InterfaceLayout::of(width);
            let (interface_padding, dispatch_padding) = match width {
                PointerWidth::Bits32 => (vec![], vec![]),
                // The dispatch table pads `DispatchTableCount` to 8 bytes.
                PointerWidth::Bits64 => (
                    vec![44..48, 60..64, 92..96],
                    vec![Range { start: 4, end: 8 }],
                ),
            };
            assert_bytes_checked(&fixture, IFACE, layout.size, &interface_padding);
            assert_bytes_checked(&fixture, DISPATCH, 2 * w, &dispatch_padding);
            assert_bytes_checked(&fixture, INFO, 8 * w, &[]);
            let header_length = header(width, 0, 3).len();
            assert_bytes_checked(&fixture, PROCS, header_length, &[]);
        }
    }

    #[test]
    fn interface_and_anchor_budgets_are_reported() {
        let fixture = build(Spec::server(PointerWidth::Bits64));
        let scan = scan_bytes(
            &fixture.bytes,
            &RpcLimits::new(0, DEFAULT_MAX_PROCEDURES, NdrLimits::default()),
        );
        assert!(scan.interfaces.is_empty());
        assert!(rejections(&scan).is_empty());
        assert!(
            scan.anchors
                .iter()
                .all(|anchor| anchor.role == AnchorRole::NotExamined)
        );
        assert_eq!(
            scan.diagnostics,
            vec![RpcDiagnostic::BudgetHit {
                which: Budget::Interfaces { limit: 0 },
                rva: Some(fixture.at(IFACE + 24)),
            }]
        );
        assert!(!scan.complete);

        let mut data = Vec::new();
        for _ in 0..MAX_ANCHORS + 4 {
            data.extend_from_slice(&NDR20_TRANSFER_SYNTAX.to_bytes());
        }
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 16], CODE);
        builder.section(".data", &data, DATA);
        builder.entry(text, 0);
        let scan = scan_default(&builder.build().bytes);
        assert_eq!(scan.anchors.len(), MAX_ANCHORS);
        assert!(scan.diagnostics.contains(&RpcDiagnostic::BudgetHit {
            which: Budget::Anchors {
                limit: MAX_ANCHORS as u32
            },
            rva: None,
        }));
        assert!(!scan.complete);
    }

    #[test]
    fn scans_are_deterministic_and_match_the_snapshot_path() {
        let fixture = build(Spec {
            stray: true,
            ..Spec::server(PointerWidth::Bits64)
        });
        let first = json(&scan_default(&fixture.bytes));
        assert_eq!(first, json(&scan_default(&fixture.bytes)));
        let snapshot = AnalysisSnapshot::from_bytes(fixture.bytes.clone());
        let via_snapshot =
            scan_snapshot(&snapshot, &RpcLimits::default(), Cancellation::NEVER).unwrap();
        assert_eq!(json(&via_snapshot), first);
    }

    #[test]
    fn non_pe_input_is_unsupported() {
        let scan = scan_default(b"MZ not a portable executable");
        assert_eq!(scan.diagnostics, vec![RpcDiagnostic::ImageUnsupported]);
        assert!(!scan.complete && scan.interfaces.is_empty());
    }

    /// Many interfaces sharing one server info, dispatch table, and
    /// procedure format string whose headers overlap: the header at `6k` (an
    /// implicit `FC_AUTO_HANDLE`, procedure number `k`) reads its
    /// `INTERPRETER_OPT_FLAGS` (0) and parameter count (255) from the next
    /// header's bytes, so 1,024 valid procedures of 255 parameters each fit in
    /// 7.7 KB. No relocation directory, so every pointer is accepted.
    fn amplifier(interfaces: usize) -> Vec<u8> {
        const DECLARED: usize = DEFAULT_MAX_PROCEDURES;
        const STRIDE: usize = 6;
        let width = PointerWidth::Bits64;
        let w = width.bytes();
        let layout = InterfaceLayout::of(width);
        let dispatch = interfaces * layout.size;
        let info = dispatch + 2 * w;
        let stub_desc = info + 8 * w;
        let offsets = stub_desc + 0x60;
        let zeros = offsets + 2 * DECLARED;
        let procs = zeros + w * DECLARED;
        // The last headers' parameters read the pattern past opnum 1,023.
        let patterns = DECLARED + 256;
        let size = procs + STRIDE * patterns;
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 16], CODE);
        let rdata = builder.section(".rdata", &vec![0; size], RDATA);
        builder.entry(text, 0);
        let rdata_rva = builder.section_rva(rdata);
        let mut out = Writer {
            bytes: vec![0; size],
            rdata: rdata_rva,
            base: 0x1_4000_0000,
            width,
            slots: Vec::new(),
        };
        for index in 0..interfaces {
            let at = index * layout.size;
            out.u32(at, layout.size as u32);
            out.syntax(at + 4, INTERFACE_GUID, index as u16, 0);
            out.syntax(at + 24, NDR20_TRANSFER_SYNTAX, 2, 0);
            out.local(at + layout.dispatch, dispatch);
            out.local(at + layout.interpreter, info);
        }
        out.u32(dispatch, DECLARED as u32);
        out.local(dispatch + w, zeros);
        out.local(info, stub_desc);
        out.local(info + w, zeros);
        out.local(info + 2 * w, procs);
        out.local(info + 3 * w, offsets);
        for k in 0..DECLARED {
            out.u16(offsets + 2 * k, (STRIDE * k) as u16);
        }
        for k in 0..patterns {
            let [lo, hi] = (k as u16).to_le_bytes();
            out.put(procs + STRIDE * k, &[0x33, 0x00, lo, hi, 0x00, 0xff]);
        }
        let mut built = builder.build();
        built.patch(rdata_rva, &out.bytes);
        built.bytes
    }

    fn vec_bytes<T>(items: &Vec<T>) -> usize {
        items.capacity() * size_of::<T>()
    }

    /// Bytes the scan's procedures, endpoints, and diagnostics keep, measured
    /// from the capacities of the result itself.
    fn decoded_bytes(scan: &RpcScan) -> usize {
        let mut total = vec_bytes(&scan.diagnostics);
        for diagnostic in &scan.diagnostics {
            if let RpcDiagnostic::StructureRejected { reason, .. } = diagnostic {
                total += match reason {
                    RejectReason::PointerUnmapped { field, .. }
                    | RejectReason::PointerUnrelocated { field, .. }
                    | RejectReason::MissingPointer { field }
                    | RejectReason::CountTooLarge { field, .. } => field.capacity(),
                    _ => 0,
                };
            }
        }
        for interface in &scan.interfaces {
            total += vec_bytes(&interface.protseq_endpoints);
            for endpoint in &interface.protseq_endpoints {
                total += endpoint.protseq.as_ref().map_or(0, String::capacity);
                total += endpoint.endpoint.as_ref().map_or(0, String::capacity);
            }
            total += vec_bytes(&interface.procedures);
            for procedure in &interface.procedures {
                let ProcedureFormat::Decoded { procedure } = &procedure.format else {
                    continue;
                };
                total += vec_bytes(&procedure.params);
                if let Some(extension) = &procedure.header.extension {
                    total += extension.extra.capacity();
                }
                for param in &procedure.params {
                    if let ParamType::Pointer { pointers, .. } = &param.kind {
                        total += vec_bytes(pointers);
                    }
                }
            }
        }
        total
    }

    fn parameters(scan: &RpcScan) -> usize {
        scan.interfaces
            .iter()
            .flat_map(|interface| &interface.procedures)
            .map(|procedure| match &procedure.format {
                ProcedureFormat::Decoded { procedure } => procedure.params.len(),
                _ => 0,
            })
            .sum()
    }

    #[test]
    fn a_work_unit_covers_what_it_keeps() {
        let diagnostic = size_of::<RpcDiagnostic>();
        // A listed procedure and its dispatch-entry and routine rejections.
        assert!(
            size_of::<Procedure>() + 2 * (diagnostic + "entry".len()) <= MAX_BYTES_PER_WORK_UNIT
        );
        // A header: at most 255 - 8 unknown extension bytes and one
        // FormatUnsupported.
        assert!(usize::from(u8::MAX) - 8 + diagnostic <= MAX_BYTES_PER_WORK_UNIT);
        // A parameter and its FormatUnsupported; a type descriptor adds one
        // pointer kind.
        assert!(size_of::<ndr::Parameter>() + diagnostic <= MAX_BYTES_PER_WORK_UNIT);
        assert!(
            size_of::<ProtseqEndpoint>() + 2 * MAX_STRING_BYTES
                <= ENDPOINT_WORK_UNITS * MAX_BYTES_PER_WORK_UNIT
        );
        assert_eq!(work_units(0), MIN_WORK_UNITS);
        assert_eq!(work_units(8_000), MIN_WORK_UNITS + 1_000);
        assert_eq!(
            work_units(usize::MAX),
            MIN_WORK_UNITS + usize::MAX / INPUT_BYTES_PER_WORK_UNIT
        );
    }

    /// A 25 KB image that, before decoding work was charged per item, made
    /// the default scan keep 64 x 1,024 x 255 parameters (about 0.9 GB).
    #[test]
    fn shared_structures_and_overlapping_headers_stay_within_the_work_bound() {
        let bytes = amplifier(DEFAULT_MAX_INTERFACES);
        assert!(bytes.len() < 32 * 1024, "{}", bytes.len());
        let scan = scan_default(&bytes);
        assert_eq!(scan.interfaces.len(), DEFAULT_MAX_INTERFACES);
        let units = work_units(bytes.len());
        let kept = decoded_bytes(&scan);
        let bound = MAX_BYTES_PER_WORK_UNIT * units;
        eprintln!(
            "{} input bytes, {units} work units, {kept} bytes kept, bound {bound}",
            bytes.len()
        );
        assert!(kept <= bound, "{kept} bytes kept, bound {bound}");
        assert!(bound < 5 * 1024 * 1024, "{bound}");
        assert!(parameters(&scan) <= units, "{}", parameters(&scan));
        let listed: usize = scan
            .interfaces
            .iter()
            .map(|interface| interface.procedures.len())
            .sum();
        assert!(listed <= units, "{listed}");
        // The first interface decodes until its own offset budget is spent:
        // 16 procedures of a header and 255 parameters.
        let first = &scan.interfaces[0];
        assert_eq!(first.procedures.len(), DEFAULT_MAX_PROCEDURES);
        for procedure in &first.procedures[..16] {
            assert_eq!(decoded(procedure).params.len(), 255);
        }
        assert_eq!(
            first.procedures[16].format,
            ProcedureFormat::Failed {
                error: NdrError::VisitBudget
            }
        );
        let last = scan.interfaces.last().unwrap();
        assert!(last.procedures.is_empty());
        assert!(scan.diagnostics.contains(&RpcDiagnostic::BudgetHit {
            which: Budget::DecodeWork {
                limit: units as u32,
            },
            rva: Some(last.rva),
        }));
        assert!(scan.diagnostics.contains(&RpcDiagnostic::BudgetHit {
            which: Budget::FormatOffsetsVisited {
                limit: ndr::DEFAULT_MAX_OFFSETS_VISITED as u32
            },
            rva: Some(first.rva),
        }));
        assert!(!scan.complete);
    }

    #[test]
    fn mutations_never_panic() {
        for (width, seed) in [
            (PointerWidth::Bits32, 0x5eed_0032),
            (PointerWidth::Bits64, 0x5eed_0064),
        ] {
            let fixture = build(Spec {
                stray: true,
                ..Spec::server(width)
            });
            for bytes in crate::test_mutations::byte_mutations(&fixture.bytes, 1_024, seed) {
                let scan = scan_default(&bytes);
                assert!(scan.interfaces.len() <= DEFAULT_MAX_INTERFACES);
                assert!(scan.anchors.len() <= MAX_ANCHORS);
            }
        }
    }
}
