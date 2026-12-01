//! NDR 2.0 procedure format strings: the `-Oif` ("Oi2") procedure header and
//! the parameter descriptors that follow it (suite plan T20 §4.5, package
//! T20-P4).
//!
//! The layouts follow the public MIDL format-string documentation
//! ("Procedure Format String Descriptors", "Oif Header", "Oif Parameter
//! Descriptors") as written from memory; T20-M3 checks them against MIDL
//! output. One procedure is:
//!
//! ```text
//! handle_type<1> Oi_flags<1> [rpc_flags<4>] proc_num<2> stack_size<2>
//! [explicit_handle_description<4|6>]
//! constant_client_buffer_size<2> constant_server_buffer_size<2>
//! INTERPRETER_OPT_FLAGS<1> number_of_params<1>
//! [extension_size<1> INTERPRETER_OPT_FLAGS2<1> ClientCorrHint<2>
//!  ServerCorrHint<2> NotifyIndex<2> [FloatDoubleMask<2> on 64-bit] ...]
//! { PARAM_ATTRIBUTES<2> stack_offset<2> (base_type<1> pad<1> | type_offset<2>) }*
//! ```
//!
//! Base-type parameters decode fully. A parameter that names the type format
//! string is followed only through pointer descriptors (`FC_RP`, `FC_UP`,
//! `FC_OP`, `FC_FP`) to a base type; any other format character gives a
//! [`TypeStop::Format`], which the interface scan reports as
//! `FormatUnsupported { code, offset }`. Strings, structures, arrays, and
//! unions decode in T20-M3.
//!
//! Every read is bounded: a format string is a slice that ends where its
//! mapped section data ends (at most [`MAX_FORMAT_STRING_BYTES`]), one
//! procedure may span at most [`NdrLimits::max_procedure_bytes`], a pointer
//! chain at most [`NdrLimits::max_nesting`] descriptors. Every item the
//! decoder keeps is paid for before it is built: a procedure header, each
//! parameter descriptor, and each type descriptor spend one format offset of
//! a per-interface [`VisitBudget`] and one unit of the scan-wide work the
//! budget carries (see [`VisitBudget::with_work`]), so overlapping headers or
//! interfaces that share one format string cannot multiply the output past
//! what the scan was given. Pointer chains are walked in a loop with a
//! visited list, so a cyclic offset stops with [`TypeStop::Cycle`] instead of
//! recursing.

use super::PointerWidth;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_PROCEDURE_BYTES: usize = 4 * 1024;
pub const DEFAULT_MAX_NESTING: usize = 16;
pub const DEFAULT_MAX_OFFSETS_VISITED: usize = 4_096;
/// Format offsets are 16-bit, so no procedure or type starts past 64 KiB.
pub const MAX_FORMAT_STRING_BYTES: usize = 0x1_0000 + DEFAULT_MAX_PROCEDURE_BYTES;

const FC_BIND_CONTEXT: u8 = 0x30;
const FC_BIND_GENERIC: u8 = 0x31;
const FC_BIND_PRIMITIVE: u8 = 0x32;
const FC_AUTO_HANDLE: u8 = 0x33;
const FC_CALLBACK_HANDLE: u8 = 0x34;

const FC_RP: u8 = 0x11;
const FC_UP: u8 = 0x12;
const FC_OP: u8 = 0x13;
const FC_FP: u8 = 0x14;
/// Pointer attribute: the pointee is a base type in the next byte.
const FC_SIMPLE_POINTER: u8 = 0x08;

const OI_HAS_RPCFLAGS: u8 = 0x08;

const OI2_SERVER_MUST_SIZE: u8 = 0x01;
const OI2_CLIENT_MUST_SIZE: u8 = 0x02;
const OI2_HAS_RETURN: u8 = 0x04;
const OI2_HAS_PIPES: u8 = 0x08;
const OI2_HAS_ASYNC_UUID: u8 = 0x20;
const OI2_HAS_EXTENSIONS: u8 = 0x40;
const OI2_HAS_ASYNC_HANDLE: u8 = 0x80;

const PARAM_MUST_SIZE: u16 = 0x0001;
const PARAM_MUST_FREE: u16 = 0x0002;
const PARAM_IS_PIPE: u16 = 0x0004;
const PARAM_IS_IN: u16 = 0x0008;
const PARAM_IS_OUT: u16 = 0x0010;
const PARAM_IS_RETURN: u16 = 0x0020;
const PARAM_IS_BASETYPE: u16 = 0x0040;
const PARAM_IS_BY_VALUE: u16 = 0x0080;
const PARAM_IS_SIMPLE_REF: u16 = 0x0100;

/// The smallest extension: size, flags2, and three 16-bit hints.
const MIN_EXTENSION_SIZE: u8 = 8;
/// The 64-bit extension adds `FloatDoubleMask`.
const EXTENSION_SIZE_WITH_FLOAT_MASK: u8 = 10;
const PARAMETER_DESCRIPTOR_SIZE: usize = 6;

/// Per-procedure decoding budgets (T20 §4.15: 4 KiB, nesting 16, 4,096
/// offsets). The defaults are also the caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdrLimits {
    pub max_procedure_bytes: usize,
    pub max_nesting: usize,
    pub max_offsets_visited: usize,
}

impl Default for NdrLimits {
    fn default() -> Self {
        Self {
            max_procedure_bytes: DEFAULT_MAX_PROCEDURE_BYTES,
            max_nesting: DEFAULT_MAX_NESTING,
            max_offsets_visited: DEFAULT_MAX_OFFSETS_VISITED,
        }
    }
}

impl NdrLimits {
    /// Budgets clamped to the caps.
    pub fn new(max_procedure_bytes: usize, max_nesting: usize, max_offsets_visited: usize) -> Self {
        Self {
            max_procedure_bytes: max_procedure_bytes.min(DEFAULT_MAX_PROCEDURE_BYTES),
            max_nesting: max_nesting.min(DEFAULT_MAX_NESTING),
            max_offsets_visited: max_offsets_visited.min(DEFAULT_MAX_OFFSETS_VISITED),
        }
    }
}

/// What one interface's decoding may still spend.
///
/// Format offsets: each procedure header, parameter descriptor, and type
/// descriptor costs one, up to [`NdrLimits::max_offsets_visited`] per
/// interface. Work units: the same visits cost one unit each, and so does
/// each procedure the caller lists ([`VisitBudget::take_work`]). Work comes
/// from a pool the caller shares across interfaces: it lends the remainder
/// with [`VisitBudget::with_work`] and takes back
/// [`VisitBudget::work_remaining`] afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisitBudget {
    remaining: usize,
    exhausted: bool,
    work: usize,
    work_exhausted: bool,
}

impl VisitBudget {
    /// `limit` format offsets and unlimited work.
    pub fn new(limit: usize) -> Self {
        Self::with_work(limit, usize::MAX)
    }

    /// `limit` format offsets and `work` units of work.
    pub fn with_work(limit: usize, work: usize) -> Self {
        Self {
            remaining: limit,
            exhausted: false,
            work,
            work_exhausted: false,
        }
    }

    /// True once a visit was refused for want of format offsets.
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// True once a visit or a listing was refused for want of work.
    pub fn work_exhausted(&self) -> bool {
        self.work_exhausted
    }

    pub fn work_remaining(&self) -> usize {
        self.work
    }

    /// The most items a caller may still build: neither budget can pay for
    /// more.
    fn affordable(&self) -> usize {
        self.remaining.min(self.work)
    }

    /// One unit of work that visits no format offset, such as a listed
    /// procedure.
    pub fn take_work(&mut self) -> bool {
        if self.work == 0 {
            self.work_exhausted = true;
            return false;
        }
        self.work -= 1;
        true
    }

    /// One format offset, which is also one unit of work.
    fn take(&mut self) -> bool {
        if self.work == 0 {
            self.work_exhausted = true;
            return false;
        }
        if self.remaining == 0 {
            self.exhausted = true;
            return false;
        }
        self.remaining -= 1;
        self.work -= 1;
        true
    }
}

/// A format string: the bytes from its start to the end of the mapped data
/// that holds it, at most [`MAX_FORMAT_STRING_BYTES`].
#[derive(Debug, Clone, Copy)]
pub struct FormatString<'a> {
    bytes: &'a [u8],
    rva: Option<u32>,
}

impl<'a> FormatString<'a> {
    pub fn new(bytes: &'a [u8], rva: Option<u32>) -> Self {
        Self {
            bytes: &bytes[..bytes.len().min(MAX_FORMAT_STRING_BYTES)],
            rva,
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The RVA of `offset`, when the string's own RVA is known.
    pub fn rva_at(&self, offset: usize) -> Option<u32> {
        self.rva?.checked_add(u32::try_from(offset).ok()?)
    }

    fn byte(&self, offset: usize) -> Option<u8> {
        self.bytes.get(offset).copied()
    }

    fn u16_at(&self, offset: usize) -> Option<u16> {
        let bytes = self.bytes.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }
}

/// Which format string an offset indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatStringKind {
    Procedure,
    Type,
}

/// An NDR base type (`FC_BYTE` through `FC_ERROR_STATUS_T`, `FC_INT3264`,
/// `FC_UINT3264`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseType {
    Byte,
    Char,
    Small,
    USmall,
    WChar,
    Short,
    UShort,
    Long,
    ULong,
    Float,
    Hyper,
    Double,
    Enum16,
    Enum32,
    Ignore,
    ErrorStatus,
    Int3264,
    UInt3264,
}

impl BaseType {
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0x01 => Self::Byte,
            0x02 => Self::Char,
            0x03 => Self::Small,
            0x04 => Self::USmall,
            0x05 => Self::WChar,
            0x06 => Self::Short,
            0x07 => Self::UShort,
            0x08 => Self::Long,
            0x09 => Self::ULong,
            0x0a => Self::Float,
            0x0b => Self::Hyper,
            0x0c => Self::Double,
            0x0d => Self::Enum16,
            0x0e => Self::Enum32,
            0x0f => Self::Ignore,
            0x10 => Self::ErrorStatus,
            0xb8 => Self::Int3264,
            0xb9 => Self::UInt3264,
            _ => return None,
        })
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::Byte => 0x01,
            Self::Char => 0x02,
            Self::Small => 0x03,
            Self::USmall => 0x04,
            Self::WChar => 0x05,
            Self::Short => 0x06,
            Self::UShort => 0x07,
            Self::Long => 0x08,
            Self::ULong => 0x09,
            Self::Float => 0x0a,
            Self::Hyper => 0x0b,
            Self::Double => 0x0c,
            Self::Enum16 => 0x0d,
            Self::Enum32 => 0x0e,
            Self::Ignore => 0x0f,
            Self::ErrorStatus => 0x10,
            Self::Int3264 => 0xb8,
            Self::UInt3264 => 0xb9,
        }
    }
}

/// A binding-handle kind (`FC_BIND_*`, `FC_AUTO_HANDLE`,
/// `FC_CALLBACK_HANDLE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandleKind {
    Context,
    Generic,
    Primitive,
    Auto,
    Callback,
}

/// The explicit-handle description that follows `stack_size` when
/// `handle_type` is 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitHandle {
    pub kind: HandleKind,
    pub flags: u8,
    /// Stack offset of the handle parameter.
    pub stack_offset: u16,
    /// The binding-routine-pair index (generic) or the rundown-routine index
    /// (context).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routine_index: Option<u8>,
    /// The parameter number (context) or the pad byte (generic).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing: Option<u8>,
}

/// `INTERPRETER_OPT_FLAGS`, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oi2Flags {
    pub server_must_size: bool,
    pub client_must_size: bool,
    pub has_return: bool,
    pub has_pipes: bool,
    pub has_async_uuid: bool,
    pub has_extensions: bool,
    pub has_async_handle: bool,
}

impl Oi2Flags {
    pub const fn from_bits(bits: u8) -> Self {
        Self {
            server_must_size: bits & OI2_SERVER_MUST_SIZE != 0,
            client_must_size: bits & OI2_CLIENT_MUST_SIZE != 0,
            has_return: bits & OI2_HAS_RETURN != 0,
            has_pipes: bits & OI2_HAS_PIPES != 0,
            has_async_uuid: bits & OI2_HAS_ASYNC_UUID != 0,
            has_extensions: bits & OI2_HAS_EXTENSIONS != 0,
            has_async_handle: bits & OI2_HAS_ASYNC_HANDLE != 0,
        }
    }
}

/// The Oi2 header extension (`NDR_PROC_HEADER_EXTS`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extension {
    /// The declared extension size, its own byte included.
    pub size: u8,
    /// `INTERPRETER_OPT_FLAGS2`, raw.
    pub flags2: u8,
    pub client_corr_hint: u16,
    pub server_corr_hint: u16,
    pub notify_index: u16,
    /// Present in 64-bit images whose extension is at least 10 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub float_double_mask: Option<u16>,
    /// Bytes past the fields this decoder knows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<u8>,
}

/// One decoded Oi2 procedure header. Every header byte lands in a field, so
/// two headers that differ in any byte decode differently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcHeader {
    /// `handle_type`, raw: 0 for an explicit handle.
    pub handle_type: u8,
    /// The implicit handle kind when `handle_type` is not 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implicit_handle: Option<HandleKind>,
    /// `Oi_flags`, raw.
    pub oi_flags: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_flags: Option<u32>,
    pub proc_num: u16,
    pub stack_size: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_handle: Option<ExplicitHandle>,
    pub client_buffer_size: u16,
    pub server_buffer_size: u16,
    /// `INTERPRETER_OPT_FLAGS`, raw.
    pub oi2_flags: u8,
    pub oi2: Oi2Flags,
    pub param_count: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<Extension>,
    /// Header bytes, parameters excluded.
    pub length: u32,
}

/// A pointer descriptor kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerKind {
    Ref,
    Unique,
    Object,
    Full,
}

impl PointerKind {
    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            FC_RP => Self::Ref,
            FC_UP => Self::Unique,
            FC_OP => Self::Object,
            FC_FP => Self::Full,
            _ => return None,
        })
    }
}

/// Why a parameter type was not decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TypeStop {
    /// A format character this decoder does not handle
    /// (`FormatUnsupported`).
    Format {
        string: FormatStringKind,
        code: u8,
        offset: u32,
    },
    /// A pointer chain came back to an offset it already visited.
    Cycle { offset: u32 },
    /// An offset outside the mapped type format string.
    OutOfRange { offset: i64, len: u32 },
    /// A pointer chain longer than the nesting budget.
    NestingTooDeep { limit: u32 },
    /// The interface's visit budget ran out.
    VisitBudget,
    /// The stub descriptor names no readable type format string.
    NoTypeString,
}

/// A parameter's type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ParamType {
    Base {
        base: BaseType,
    },
    /// Pointers, outermost first, ending at a base type.
    Pointer {
        pointers: Vec<PointerKind>,
        pointee: BaseType,
    },
    Unsupported {
        /// The type offset, or `None` for a base-type descriptor whose
        /// format character is not a base type.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        type_offset: Option<u16>,
        stop: TypeStop,
    },
}

/// One Oif parameter descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parameter {
    /// Offset of the descriptor in the procedure format string.
    pub descriptor_offset: u32,
    /// `PARAM_ATTRIBUTES`, raw.
    pub attributes: u16,
    pub is_in: bool,
    pub is_out: bool,
    pub is_return: bool,
    pub is_base_type: bool,
    pub is_simple_ref: bool,
    pub is_by_value: bool,
    pub must_size: bool,
    pub must_free: bool,
    pub is_pipe: bool,
    /// `ServerAllocSize` in bytes (the 3-bit field times 8).
    pub server_alloc_size: u16,
    pub stack_offset: u16,
    pub kind: ParamType,
}

/// A decoded procedure: header and parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Procedure {
    /// Offset of the header in the procedure format string.
    pub offset: u32,
    pub header: ProcHeader,
    pub params: Vec<Parameter>,
    /// Bytes from the header to the end of the last parameter.
    pub length: u32,
}

impl Procedure {
    /// The parameters whose type stopped, by index.
    pub fn stops(&self) -> impl Iterator<Item = (usize, &TypeStop)> {
        self.params
            .iter()
            .enumerate()
            .filter_map(|(index, param)| match &param.kind {
                ParamType::Unsupported { stop, .. } => Some((index, stop)),
                _ => None,
            })
    }
}

/// Why a procedure did not decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdrError {
    #[error("Format offset {offset:#x} is outside the {len:#x} mapped bytes of the format string.")]
    OffsetOutOfRange { offset: u32, len: u32 },
    #[error("The procedure at {offset:#x} runs past the mapped format string at {end:#x}.")]
    Truncated { offset: u32, end: u32 },
    #[error("The procedure at {offset:#x} is longer than {limit} bytes.")]
    ProcedureTooLong { offset: u32, limit: u32 },
    #[error("Procedure number {proc_num} does not match opnum {opnum}.")]
    ProcNumMismatch { opnum: u32, proc_num: u16 },
    #[error("The Oi2 header extension declares {size} bytes, fewer than its fixed fields.")]
    ExtensionTooShort { size: u8 },
    #[error("Format character {code:#04x} at procedure offset {offset:#x} is not supported.")]
    FormatUnsupported { code: u8, offset: u32 },
    #[error("The format-offset table entry at RVA {rva:#x} is not mapped.")]
    OffsetEntryUnmapped { rva: u32 },
    #[error("The interface's budget of format offsets, or the scan's decoding work, is spent.")]
    VisitBudget,
}

/// Reads one procedure under its byte budget.
struct Cursor<'a> {
    string: FormatString<'a>,
    start: usize,
    pos: usize,
    limit: usize,
}

impl Cursor<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], NdrError> {
        let end = self.pos + count;
        if end - self.start > self.limit {
            return Err(NdrError::ProcedureTooLong {
                offset: self.start as u32,
                limit: self.limit as u32,
            });
        }
        let bytes = self
            .string
            .bytes
            .get(self.pos..end)
            .ok_or(NdrError::Truncated {
                offset: self.start as u32,
                end: self.string.len() as u32,
            })?;
        self.pos = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, NdrError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, NdrError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, NdrError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

/// Decode the procedure whose header starts at `offset` of `procedures`.
/// `opnum`, when given, must equal the header's procedure number. `types`
/// is the stub descriptor's type format string.
pub fn decode_procedure(
    procedures: FormatString<'_>,
    types: Option<FormatString<'_>>,
    offset: u16,
    opnum: Option<u32>,
    width: PointerWidth,
    limits: &NdrLimits,
    budget: &mut VisitBudget,
) -> Result<Procedure, NdrError> {
    let start = usize::from(offset);
    if start >= procedures.len() {
        return Err(NdrError::OffsetOutOfRange {
            offset: u32::from(offset),
            len: procedures.len() as u32,
        });
    }
    if !budget.take() {
        return Err(NdrError::VisitBudget);
    }
    let mut cursor = Cursor {
        string: procedures,
        start,
        pos: start,
        limit: limits.max_procedure_bytes.min(DEFAULT_MAX_PROCEDURE_BYTES),
    };
    let header = header(&mut cursor, width)?;
    if let Some(opnum) = opnum
        && u32::from(header.proc_num) != opnum
    {
        return Err(NdrError::ProcNumMismatch {
            opnum,
            proc_num: header.proc_num,
        });
    }
    // Reserve only what the budget can pay for; each descriptor is charged
    // before it is decoded.
    let mut params = Vec::with_capacity(usize::from(header.param_count).min(budget.affordable()));
    for _ in 0..header.param_count {
        if !budget.take() {
            return Err(NdrError::VisitBudget);
        }
        let descriptor_offset = cursor.pos as u32;
        let descriptor = cursor.take(PARAMETER_DESCRIPTOR_SIZE)?;
        let attributes = u16::from_le_bytes([descriptor[0], descriptor[1]]);
        let stack_offset = u16::from_le_bytes([descriptor[2], descriptor[3]]);
        let kind = if attributes & PARAM_IS_BASETYPE != 0 {
            let code = descriptor[4];
            match BaseType::from_code(code) {
                Some(base) => ParamType::Base { base },
                None => ParamType::Unsupported {
                    type_offset: None,
                    stop: TypeStop::Format {
                        string: FormatStringKind::Procedure,
                        code,
                        offset: descriptor_offset + 4,
                    },
                },
            }
        } else {
            let type_offset = u16::from_le_bytes([descriptor[4], descriptor[5]]);
            walk_type(types, type_offset, limits, budget)
        };
        params.push(Parameter {
            descriptor_offset,
            attributes,
            is_in: attributes & PARAM_IS_IN != 0,
            is_out: attributes & PARAM_IS_OUT != 0,
            is_return: attributes & PARAM_IS_RETURN != 0,
            is_base_type: attributes & PARAM_IS_BASETYPE != 0,
            is_simple_ref: attributes & PARAM_IS_SIMPLE_REF != 0,
            is_by_value: attributes & PARAM_IS_BY_VALUE != 0,
            must_size: attributes & PARAM_MUST_SIZE != 0,
            must_free: attributes & PARAM_MUST_FREE != 0,
            is_pipe: attributes & PARAM_IS_PIPE != 0,
            server_alloc_size: (attributes >> 13) * 8,
            stack_offset,
            kind,
        });
    }
    Ok(Procedure {
        offset: start as u32,
        header,
        params,
        length: (cursor.pos - start) as u32,
    })
}

fn header(cursor: &mut Cursor<'_>, width: PointerWidth) -> Result<ProcHeader, NdrError> {
    let handle_offset = cursor.pos as u32;
    let handle_type = cursor.u8()?;
    let implicit_handle = match handle_type {
        0 => None,
        FC_BIND_GENERIC => Some(HandleKind::Generic),
        FC_BIND_PRIMITIVE => Some(HandleKind::Primitive),
        FC_AUTO_HANDLE => Some(HandleKind::Auto),
        FC_CALLBACK_HANDLE => Some(HandleKind::Callback),
        code => {
            return Err(NdrError::FormatUnsupported {
                code,
                offset: handle_offset,
            });
        }
    };
    let oi_flags = cursor.u8()?;
    let rpc_flags = if oi_flags & OI_HAS_RPCFLAGS != 0 {
        Some(cursor.u32()?)
    } else {
        None
    };
    let proc_num = cursor.u16()?;
    let stack_size = cursor.u16()?;
    let explicit_handle = if handle_type == 0 {
        Some(explicit_handle(cursor)?)
    } else {
        None
    };
    let client_buffer_size = cursor.u16()?;
    let server_buffer_size = cursor.u16()?;
    let oi2_flags = cursor.u8()?;
    let oi2 = Oi2Flags::from_bits(oi2_flags);
    let param_count = cursor.u8()?;
    let extension = if oi2.has_extensions {
        Some(extension(cursor, width)?)
    } else {
        None
    };
    Ok(ProcHeader {
        handle_type,
        implicit_handle,
        oi_flags,
        rpc_flags,
        proc_num,
        stack_size,
        explicit_handle,
        client_buffer_size,
        server_buffer_size,
        oi2_flags,
        oi2,
        param_count,
        extension,
        length: cursor.pos as u32 - handle_offset,
    })
}

fn explicit_handle(cursor: &mut Cursor<'_>) -> Result<ExplicitHandle, NdrError> {
    let offset = cursor.pos as u32;
    let code = cursor.u8()?;
    let kind = match code {
        FC_BIND_PRIMITIVE => HandleKind::Primitive,
        FC_BIND_GENERIC => HandleKind::Generic,
        FC_BIND_CONTEXT => HandleKind::Context,
        code => return Err(NdrError::FormatUnsupported { code, offset }),
    };
    let flags = cursor.u8()?;
    let stack_offset = cursor.u16()?;
    let (routine_index, trailing) = if kind == HandleKind::Primitive {
        (None, None)
    } else {
        (Some(cursor.u8()?), Some(cursor.u8()?))
    };
    Ok(ExplicitHandle {
        kind,
        flags,
        stack_offset,
        routine_index,
        trailing,
    })
}

fn extension(cursor: &mut Cursor<'_>, width: PointerWidth) -> Result<Extension, NdrError> {
    let size = cursor.u8()?;
    if size < MIN_EXTENSION_SIZE {
        return Err(NdrError::ExtensionTooShort { size });
    }
    let flags2 = cursor.u8()?;
    let client_corr_hint = cursor.u16()?;
    let server_corr_hint = cursor.u16()?;
    let notify_index = cursor.u16()?;
    let mut used = MIN_EXTENSION_SIZE;
    let float_double_mask =
        if width == PointerWidth::Bits64 && size >= EXTENSION_SIZE_WITH_FLOAT_MASK {
            used = EXTENSION_SIZE_WITH_FLOAT_MASK;
            Some(cursor.u16()?)
        } else {
            None
        };
    let extra = cursor.take(usize::from(size - used))?.to_vec();
    Ok(Extension {
        size,
        flags2,
        client_corr_hint,
        server_corr_hint,
        notify_index,
        float_double_mask,
        extra,
    })
}

/// Follow a type offset through pointer descriptors to a base type. A loop
/// with a visited list, never recursion.
fn walk_type(
    types: Option<FormatString<'_>>,
    type_offset: u16,
    limits: &NdrLimits,
    budget: &mut VisitBudget,
) -> ParamType {
    let unsupported = |stop| ParamType::Unsupported {
        type_offset: Some(type_offset),
        stop,
    };
    let Some(types) = types else {
        return unsupported(TypeStop::NoTypeString);
    };
    let len = types.len() as u32;
    let out_of_range = |offset: i64| TypeStop::OutOfRange { offset, len };
    let nesting = limits.max_nesting.min(DEFAULT_MAX_NESTING);
    let mut pointers = Vec::new();
    let mut visited: Vec<usize> = Vec::new();
    let mut at = i64::from(type_offset);
    loop {
        let Some(offset) = usize::try_from(at)
            .ok()
            .filter(|&offset| offset < types.len())
        else {
            return unsupported(out_of_range(at));
        };
        if visited.contains(&offset) {
            return unsupported(TypeStop::Cycle {
                offset: offset as u32,
            });
        }
        if visited.len() >= nesting {
            return unsupported(TypeStop::NestingTooDeep {
                limit: nesting as u32,
            });
        }
        if !budget.take() {
            return unsupported(TypeStop::VisitBudget);
        }
        visited.push(offset);
        let code = types.bytes[offset];
        if let Some(base) = BaseType::from_code(code) {
            return if pointers.is_empty() {
                ParamType::Base { base }
            } else {
                ParamType::Pointer {
                    pointers,
                    pointee: base,
                }
            };
        }
        let Some(kind) = PointerKind::from_code(code) else {
            return unsupported(TypeStop::Format {
                string: FormatStringKind::Type,
                code,
                offset: offset as u32,
            });
        };
        let Some(attributes) = types.byte(offset + 1) else {
            return unsupported(out_of_range(offset as i64 + 1));
        };
        pointers.push(kind);
        if attributes & FC_SIMPLE_POINTER != 0 {
            let pointee = offset + 2;
            let Some(code) = types.byte(pointee) else {
                return unsupported(out_of_range(pointee as i64));
            };
            return match BaseType::from_code(code) {
                Some(base) => ParamType::Pointer {
                    pointers,
                    pointee: base,
                },
                None => unsupported(TypeStop::Format {
                    string: FormatStringKind::Type,
                    code,
                    offset: pointee as u32,
                }),
            };
        }
        // The pointee offset is relative to the offset field itself.
        let field = offset + 2;
        let Some(relative) = types.u16_at(field) else {
            return unsupported(out_of_range(field as i64));
        };
        at = field as i64 + i64::from(relative as i16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `long Proc0([in] handle_t h, [in] long a, [out] long *b)` as MIDL
    /// `/Oicf` writes it for x64: explicit primitive handle, RPC flags, a
    /// 10-byte extension, and three base-type parameters (the last is the
    /// return value).
    const PROC0_X64: [u8; 48] = [
        0x00, 0x48, // handle_type explicit, Oi_flags HAS_RPCFLAGS | 0x40
        0x00, 0x00, 0x00, 0x00, // rpc_flags
        0x00, 0x00, // proc_num 0
        0x20, 0x00, // stack size 0x20
        0x32, 0x00, 0x00, 0x00, // FC_BIND_PRIMITIVE, flags 0, stack offset 0
        0x08, 0x00, // client buffer 8
        0x24, 0x00, // server buffer 0x24
        0x44, // Oi2: has return, has extensions
        0x03, // three parameters
        0x0a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // extension
        0x48, 0x00, 0x08, 0x00, 0x08, 0x00, // [in] long, stack 8
        0x50, 0x21, 0x10, 0x00, 0x08, 0x00, // [out] simple-ref long, alloc 8
        0x70, 0x00, 0x18, 0x00, 0x08, 0x00, // return long, stack 0x18
    ];

    fn decode(bytes: &[u8], types: Option<&[u8]>, offset: u16) -> Result<Procedure, NdrError> {
        decode_procedure(
            FormatString::new(bytes, Some(0x2000)),
            types.map(|types| FormatString::new(types, Some(0x3000))),
            offset,
            Some(0),
            PointerWidth::Bits64,
            &NdrLimits::default(),
            &mut VisitBudget::new(DEFAULT_MAX_OFFSETS_VISITED),
        )
    }

    #[test]
    fn decodes_oi2_header_and_base_parameters() {
        let procedure = decode(&PROC0_X64, None, 0).unwrap();
        let header = &procedure.header;
        assert_eq!(header.handle_type, 0);
        assert_eq!(header.oi_flags, 0x48);
        assert_eq!(header.rpc_flags, Some(0));
        assert_eq!(header.proc_num, 0);
        assert_eq!(header.stack_size, 0x20);
        assert_eq!(
            header.explicit_handle,
            Some(ExplicitHandle {
                kind: HandleKind::Primitive,
                flags: 0,
                stack_offset: 0,
                routine_index: None,
                trailing: None,
            })
        );
        assert_eq!(header.client_buffer_size, 8);
        assert_eq!(header.server_buffer_size, 0x24);
        assert!(header.oi2.has_return && header.oi2.has_extensions);
        assert!(!header.oi2.server_must_size && !header.oi2.has_pipes);
        assert_eq!(header.param_count, 3);
        let extension = header.extension.as_ref().unwrap();
        assert_eq!((extension.size, extension.flags2), (10, 1));
        assert_eq!(extension.float_double_mask, Some(0));
        assert_eq!(header.length, 30);
        assert_eq!(procedure.length, 48);
        let params = &procedure.params;
        assert_eq!(params.len(), 3);
        assert!(params[0].is_in && !params[0].is_out && params[0].is_base_type);
        assert_eq!(params[0].stack_offset, 8);
        assert_eq!(
            params[0].kind,
            ParamType::Base {
                base: BaseType::Long
            }
        );
        assert!(params[1].is_out && params[1].is_simple_ref && !params[1].is_in);
        assert_eq!(params[1].server_alloc_size, 8);
        assert!(params[2].is_return && params[2].is_out);
        assert_eq!(params[2].descriptor_offset, 42);
    }

    #[test]
    fn x86_extension_has_no_float_mask() {
        let mut bytes = PROC0_X64.to_vec();
        // Eight-byte extension, as 32-bit MIDL writes it.
        bytes[20] = 8;
        bytes.drain(28..30);
        let procedure = decode_procedure(
            FormatString::new(&bytes, None),
            None,
            0,
            Some(0),
            PointerWidth::Bits32,
            &NdrLimits::default(),
            &mut VisitBudget::new(16),
        )
        .unwrap();
        let extension = procedure.header.extension.unwrap();
        assert_eq!(extension.float_double_mask, None);
        assert!(extension.extra.is_empty());
        assert_eq!(procedure.header.length, 28);
        assert_eq!(procedure.params.len(), 3);
    }

    #[test]
    fn every_header_byte_changes_the_decoding() {
        let original = decode(&PROC0_X64, None, 0).unwrap();
        let header_length = original.header.length as usize;
        for at in 0..header_length {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut bytes = PROC0_X64.to_vec();
                bytes[at] ^= mask;
                let mutated = decode(&bytes, None, 0);
                assert_ne!(
                    mutated.as_ref().map(|procedure| &procedure.header),
                    Ok(&original.header),
                    "byte {at} ^ {mask:#x} left the header unchanged"
                );
            }
        }
    }

    #[test]
    fn header_errors_are_typed() {
        let mut bytes = PROC0_X64.to_vec();
        bytes[0] = 0x77;
        assert_eq!(
            decode(&bytes, None, 0),
            Err(NdrError::FormatUnsupported {
                code: 0x77,
                offset: 0
            })
        );
        let mut bytes = PROC0_X64.to_vec();
        bytes[6] = 5;
        assert_eq!(
            decode(&bytes, None, 0),
            Err(NdrError::ProcNumMismatch {
                opnum: 0,
                proc_num: 5
            })
        );
        let mut bytes = PROC0_X64.to_vec();
        bytes[20] = 4;
        assert_eq!(
            decode(&bytes, None, 0),
            Err(NdrError::ExtensionTooShort { size: 4 })
        );
        assert_eq!(
            decode(&PROC0_X64[..40], None, 0),
            Err(NdrError::Truncated { offset: 0, end: 40 })
        );
        assert_eq!(
            decode(&PROC0_X64, None, 48),
            Err(NdrError::OffsetOutOfRange {
                offset: 48,
                len: 48
            })
        );
        // 255 parameters overrun a 1 KiB procedure budget before the string.
        let mut bytes = PROC0_X64.to_vec();
        bytes[19] = 0xff;
        bytes.resize(4096, 0x48);
        let limited = decode_procedure(
            FormatString::new(&bytes, None),
            None,
            0,
            None,
            PointerWidth::Bits64,
            &NdrLimits::new(1024, 16, 4096),
            &mut VisitBudget::new(4096),
        );
        assert_eq!(
            limited,
            Err(NdrError::ProcedureTooLong {
                offset: 0,
                limit: 1024
            })
        );
    }

    fn param_with_type(type_offset: u16) -> Vec<u8> {
        let mut bytes = PROC0_X64[..30].to_vec();
        bytes[19] = 1;
        bytes.extend_from_slice(&[0x0b, 0x01, 0x08, 0x00]);
        bytes.extend_from_slice(&type_offset.to_le_bytes());
        bytes
    }

    /// Type string: 0 `FC_RP [simple] FC_C_WSTRING`; 4 and 8 two unique
    /// pointers pointing at each other; 12 `FC_UP [simple] FC_LONG`; 16
    /// `FC_FP` to 20, `FC_RP [simple] FC_HYPER`; 24 `FC_UP` far outside.
    const TYPES: [u8; 28] = [
        0x11, 0x08, 0x25, 0x5c, // 0
        0x12, 0x00, 0x02, 0x00, // 4 -> 8
        0x12, 0x00, 0xfa, 0xff, // 8 -> 4
        0x12, 0x08, 0x08, 0x5c, // 12
        0x14, 0x00, 0x02, 0x00, // 16 -> 20
        0x11, 0x08, 0x0b, 0x5c, // 20
        0x12, 0x00, 0xff, 0x7f, // 24 -> 0x8019
    ];

    fn param_kind(type_offset: u16) -> ParamType {
        decode(&param_with_type(type_offset), Some(&TYPES), 0)
            .unwrap()
            .params
            .remove(0)
            .kind
    }

    #[test]
    fn pointer_chains_reach_base_types() {
        assert_eq!(
            param_kind(12),
            ParamType::Pointer {
                pointers: vec![PointerKind::Unique],
                pointee: BaseType::Long
            }
        );
        assert_eq!(
            param_kind(16),
            ParamType::Pointer {
                pointers: vec![PointerKind::Full, PointerKind::Ref],
                pointee: BaseType::Hyper
            }
        );
    }

    #[test]
    fn unsupported_cyclic_and_out_of_range_types_stop() {
        assert_eq!(
            param_kind(0),
            ParamType::Unsupported {
                type_offset: Some(0),
                stop: TypeStop::Format {
                    string: FormatStringKind::Type,
                    code: 0x25,
                    offset: 2
                }
            }
        );
        assert_eq!(
            param_kind(4),
            ParamType::Unsupported {
                type_offset: Some(4),
                stop: TypeStop::Cycle { offset: 4 }
            }
        );
        assert_eq!(
            param_kind(24),
            ParamType::Unsupported {
                type_offset: Some(24),
                stop: TypeStop::OutOfRange {
                    offset: 26 + 0x7fff,
                    len: 28
                }
            }
        );
        assert_eq!(
            param_kind(400),
            ParamType::Unsupported {
                type_offset: Some(400),
                stop: TypeStop::OutOfRange {
                    offset: 400,
                    len: 28
                }
            }
        );
        let none = decode(&param_with_type(12), None, 0).unwrap();
        assert_eq!(
            none.params[0].kind,
            ParamType::Unsupported {
                type_offset: Some(12),
                stop: TypeStop::NoTypeString
            }
        );
    }

    #[test]
    fn nesting_and_visit_budgets_stop_long_chains() {
        // Sixteen unique pointers, each to the next, then FC_LONG.
        let mut chain = Vec::new();
        for _ in 0..17 {
            chain.extend_from_slice(&[0x12, 0x00, 0x02, 0x00]);
        }
        chain.push(0x08);
        let procedure = decode(&param_with_type(0), Some(&chain), 0).unwrap();
        assert_eq!(
            procedure.params[0].kind,
            ParamType::Unsupported {
                type_offset: Some(0),
                stop: TypeStop::NestingTooDeep { limit: 16 }
            }
        );
        let mut budget = VisitBudget::new(3);
        let procedure = decode_procedure(
            FormatString::new(&param_with_type(0), None),
            Some(FormatString::new(&chain, None)),
            0,
            Some(0),
            PointerWidth::Bits64,
            &NdrLimits::default(),
            &mut budget,
        )
        .unwrap();
        assert_eq!(
            procedure.params[0].kind,
            ParamType::Unsupported {
                type_offset: Some(0),
                stop: TypeStop::VisitBudget
            }
        );
        assert!(budget.exhausted());
        assert_eq!(
            decode_procedure(
                FormatString::new(&PROC0_X64, None),
                None,
                0,
                Some(0),
                PointerWidth::Bits64,
                &NdrLimits::default(),
                &mut budget,
            ),
            Err(NdrError::VisitBudget)
        );
    }

    fn decode_proc0(budget: &mut VisitBudget) -> Result<Procedure, NdrError> {
        decode_procedure(
            FormatString::new(&PROC0_X64, None),
            None,
            0,
            Some(0),
            PointerWidth::Bits64,
            &NdrLimits::default(),
            budget,
        )
    }

    #[test]
    fn every_parameter_descriptor_spends_the_budget() {
        // A header and three base-type parameters: four format offsets.
        let mut budget = VisitBudget::new(3);
        assert_eq!(decode_proc0(&mut budget), Err(NdrError::VisitBudget));
        assert!(budget.exhausted() && !budget.work_exhausted());
        let mut budget = VisitBudget::new(4);
        assert_eq!(decode_proc0(&mut budget).unwrap().params.len(), 3);
        assert!(!budget.exhausted());
        // Work is spent at the same rate, and runs out on its own.
        let mut budget = VisitBudget::with_work(DEFAULT_MAX_OFFSETS_VISITED, 5);
        decode_proc0(&mut budget).unwrap();
        assert_eq!(budget.work_remaining(), 1);
        assert!(budget.take_work());
        assert_eq!(decode_proc0(&mut budget), Err(NdrError::VisitBudget));
        assert!(budget.work_exhausted() && !budget.exhausted());
        assert!(!budget.take_work());
        assert_eq!(budget.work_remaining(), 0);
    }

    /// Headers six bytes apart, each taking its parameter count (255) from
    /// the next header's bytes: every procedure is valid, and together they
    /// would keep 1,024 x 255 parameters from 7.8 KB.
    #[test]
    fn overlapping_headers_share_one_budget() {
        let mut bytes = Vec::new();
        for k in 0..1_300u16 {
            let [lo, hi] = k.to_le_bytes();
            bytes.extend_from_slice(&[0x33, 0x00, lo, hi, 0x00, 0xff]);
        }
        let mut budget = VisitBudget::new(DEFAULT_MAX_OFFSETS_VISITED);
        let mut kept = 0;
        let mut decoded = 0;
        for k in 0..1_024u16 {
            let result = decode_procedure(
                FormatString::new(&bytes, None),
                None,
                k * 6,
                Some(u32::from(k)),
                PointerWidth::Bits64,
                &NdrLimits::default(),
                &mut budget,
            );
            match result {
                Ok(procedure) => {
                    assert_eq!(procedure.header.proc_num, k);
                    assert_eq!(procedure.params.len(), 255);
                    decoded += 1;
                    kept += 1 + procedure.params.len();
                }
                Err(error) => assert_eq!(error, NdrError::VisitBudget),
            }
        }
        assert_eq!(decoded, DEFAULT_MAX_OFFSETS_VISITED / 256);
        assert!(kept <= DEFAULT_MAX_OFFSETS_VISITED, "{kept}");
        assert!(budget.exhausted());
    }

    #[test]
    fn unknown_base_type_code_is_unsupported() {
        let mut bytes = PROC0_X64.to_vec();
        bytes[34] = 0x25;
        let procedure = decode(&bytes, None, 0).unwrap();
        assert_eq!(
            procedure.params[0].kind,
            ParamType::Unsupported {
                type_offset: None,
                stop: TypeStop::Format {
                    string: FormatStringKind::Procedure,
                    code: 0x25,
                    offset: 34
                }
            }
        );
        assert_eq!(procedure.stops().count(), 1);
    }

    #[test]
    fn mutations_never_panic() {
        let mut seed = PROC0_X64.to_vec();
        seed.extend_from_slice(&TYPES);
        for bytes in crate::test_mutations::byte_mutations(&seed, 2_048, 0x7e57_4e44) {
            let split = bytes.len().min(48);
            let _ = decode(&bytes[..split], Some(&bytes[split..]), 0);
            let _ = decode(&bytes, Some(&bytes), 7);
        }
    }

    #[test]
    fn base_type_codes_round_trip() {
        for code in 0..=u8::MAX {
            if let Some(base) = BaseType::from_code(code) {
                assert_eq!(base.code(), code);
            }
        }
        assert_eq!(BaseType::from_code(0x00), None);
        assert_eq!(BaseType::from_code(0x11), None);
    }
}
