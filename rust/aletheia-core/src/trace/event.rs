//! Records of the JSON-lines chunks (`MODS`, `THRD`, `EVNT`, `INST`, `DIAG`)
//! and the binary `STEP` record (T08 §4.3).
//!
//! Tagged records (`Event`, `Instrumentation`, `RecordedDiagnostic`) carry a
//! `kind` field. A kind this reader does not know decodes to `Unknown { kind }`
//! so a newer minor version still loads; the writer refuses to write one,
//! because its fields are gone. Every string a record carries came from the
//! traced process or its producer and is untrusted.

use super::format::{
    FieldError, HeapBytes, Limits, Sha256Digest, check_count, check_range, check_text, hex,
    open_enum,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const MAX_API_ARGS: usize = 64;
pub const MAX_MATCH_EVIDENCE: usize = 8;
pub const MAX_INSN_BYTES: usize = 15;
pub const MAX_STEP_REG_WRITES: usize = 64;
pub const MAX_STEP_MEM: usize = 32;
pub const MAX_STEP_VALUE_BYTES: usize = 64;
/// Fixed part of a `STEP` body: seq, tid, va, and the three count bytes.
const STEP_FIXED_BYTES: usize = 8 + 4 + 8 + 1 + 1 + 1;

/// An address with its module-relative form when the producer resolved one.
/// `module` indexes `MODS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loc {
    #[serde(with = "hex")]
    pub va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
}

impl Loc {
    pub fn va(va: u64) -> Self {
        Self {
            va,
            module: None,
            rva: None,
        }
    }

    pub fn in_module(va: u64, module: u16, rva: u32) -> Self {
        Self {
            va,
            module: Some(module),
            rva: Some(rva),
        }
    }
}

open_enum! {
    /// How a loaded module was matched to an analyzed image.
    pub enum MatchEvidence {
        HeaderSha256 = "header_sha256",
        FileSha256 = "file_sha256",
        TimestampSize = "timestamp_size",
        ReportedPath = "reported_path",
    }
}

/// One `MODS` line. `path` is what the target reported and is untrusted; a
/// match to an analyzed image needs a digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub index: u16,
    #[serde(with = "hex")]
    pub base: u64,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_of_image: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<MatchEvidence>,
}

/// One `THRD` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thread {
    pub tid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Loc>,
    #[serde(default, with = "hex::option", skip_serializing_if = "Option::is_none")]
    pub teb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exited_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiRef {
    pub library: String,
    pub symbol: String,
}

/// One argument. `raw` is the register or stack value; `decoded` is bounded
/// text (a string, flag names); `blob` names a `BLOB` preview of a buffer
/// whose full length is `size`; `handle_of` is the `call_id` whose return
/// created this handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiArg {
    pub name: String,
    pub ty: String,
    #[serde(with = "hex")]
    pub raw: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle_of: Option<u64>,
}

open_enum! {
    pub enum Disposition {
        /// Passed to the target's own handlers.
        Passed = "passed",
        /// Consumed by the instrumentation.
        Handled = "handled",
    }
}

open_enum! {
    pub enum MemoryOpKind {
        Alloc = "alloc",
        Free = "free",
        Protect = "protect",
        Write = "write",
        Map = "map",
        Unmap = "unmap",
    }
}

open_enum! {
    pub enum Access {
        Read = "read",
        Write = "write",
        Execute = "execute",
    }
}

impl Access {
    /// The code `STEP` memory records use.
    pub fn code(&self) -> Option<u8> {
        match self {
            Self::Read => Some(0),
            Self::Write => Some(1),
            Self::Execute => Some(2),
            Self::Other(_) => None,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Read),
            1 => Some(Self::Write),
            2 => Some(Self::Execute),
            _ => None,
        }
    }
}

open_enum! {
    pub enum BreakpointKind {
        Software = "software",
        Hardware = "hardware",
        Page = "page",
    }
}

open_enum! {
    /// Stop reasons of the debugger seam (T08 §4.4).
    pub enum StopReason {
        Initial = "initial",
        Breakpoint = "breakpoint",
        Step = "step",
        Exception = "exception",
        ModuleLoad = "module_load",
        ThreadEvent = "thread_event",
        Exited = "exited",
        Budget = "budget",
        Timeout = "timeout",
        Cancelled = "cancelled",
        TargetLost = "target_lost",
    }
}

open_enum! {
    pub enum BudgetKind {
        Steps = "steps",
        Events = "events",
        WallClock = "wall_clock",
    }
}

/// One `EVNT` line: `seq` is the debugger-serialized order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum EventKind {
    ProcessStart {
        pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry: Option<Loc>,
    },
    ModuleLoad {
        module: u16,
    },
    ModuleUnload {
        module: u16,
    },
    ThreadStart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start: Option<Loc>,
    },
    ThreadExit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<u32>,
    },
    Exception {
        code: u32,
        va: Loc,
        first_chance: bool,
        disposition: Disposition,
    },
    ApiCall {
        call_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_call_id: Option<u64>,
        api: ApiRef,
        args: Vec<ApiArg>,
        caller: Loc,
    },
    ApiReturn {
        call_id: u64,
        #[serde(with = "hex")]
        ret: u64,
        #[serde(default)]
        out_args: Vec<ApiArg>,
    },
    MemoryOp {
        op: MemoryOpKind,
        pid: u32,
        #[serde(with = "hex")]
        base: u64,
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new: Option<u32>,
    },
    MemoryAccess {
        #[serde(with = "hex")]
        va: u64,
        size: u32,
        rw: Access,
        pc: Loc,
    },
    ChildProcess {
        pid: u32,
        parent_pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// Page stops carry the access kind and the fault VA.
    BreakpointHit {
        id: u32,
        breakpoint: BreakpointKind,
        va: Loc,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<Access>,
        #[serde(default, with = "hex::option", skip_serializing_if = "Option::is_none")]
        fault_va: Option<u64>,
    },
    Capture {
        artifact_sha256: Sha256Digest,
    },
    Stop {
        reason: StopReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        budget: Option<BudgetKind>,
    },
    /// A kind from a newer minor version; its other fields are not kept.
    #[serde(skip)]
    Unknown {
        kind: String,
    },
}

impl EventKind {
    pub const KINDS: [&'static str; 14] = [
        "ProcessStart",
        "ModuleLoad",
        "ModuleUnload",
        "ThreadStart",
        "ThreadExit",
        "Exception",
        "ApiCall",
        "ApiReturn",
        "MemoryOp",
        "MemoryAccess",
        "ChildProcess",
        "BreakpointHit",
        "Capture",
        "Stop",
    ];

    pub fn name(&self) -> &str {
        match self {
            Self::ProcessStart { .. } => "ProcessStart",
            Self::ModuleLoad { .. } => "ModuleLoad",
            Self::ModuleUnload { .. } => "ModuleUnload",
            Self::ThreadStart { .. } => "ThreadStart",
            Self::ThreadExit { .. } => "ThreadExit",
            Self::Exception { .. } => "Exception",
            Self::ApiCall { .. } => "ApiCall",
            Self::ApiReturn { .. } => "ApiReturn",
            Self::MemoryOp { .. } => "MemoryOp",
            Self::MemoryAccess { .. } => "MemoryAccess",
            Self::ChildProcess { .. } => "ChildProcess",
            Self::BreakpointHit { .. } => "BreakpointHit",
            Self::Capture { .. } => "Capture",
            Self::Stop { .. } => "Stop",
            Self::Unknown { kind } => kind,
        }
    }
}

/// One `INST` line: an instrumentation write into the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instrumentation {
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    #[serde(flatten)]
    pub kind: InstrumentationKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum InstrumentationKind {
    /// `set` is true when the 0xCC is planted and false when it is removed.
    Int3 {
        va: Loc,
        set: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        original_sha256: Option<Sha256Digest>,
    },
    DebugRegisters {
        #[serde(with = "hex")]
        dr0: u64,
        #[serde(with = "hex")]
        dr1: u64,
        #[serde(with = "hex")]
        dr2: u64,
        #[serde(with = "hex")]
        dr3: u64,
        #[serde(with = "hex")]
        dr7: u64,
    },
    PageProtection {
        #[serde(with = "hex")]
        base: u64,
        size: u64,
        old: u32,
        new: u32,
    },
    PebField {
        field: String,
        offset: u32,
        #[serde(with = "hex")]
        old: u64,
        #[serde(with = "hex")]
        new: u64,
    },
    /// `reg` uses the `STEP` register ids ([`reg`]).
    RegisterOverride {
        reg: u16,
        #[serde(with = "hex")]
        old: u64,
        #[serde(with = "hex")]
        new: u64,
    },
    MemoryWrite {
        va: Loc,
        size: u32,
        original_sha256: Sha256Digest,
        new_sha256: Sha256Digest,
    },
    #[serde(skip)]
    Unknown { kind: String },
}

impl InstrumentationKind {
    pub const KINDS: [&'static str; 6] = [
        "Int3",
        "DebugRegisters",
        "PageProtection",
        "PebField",
        "RegisterOverride",
        "MemoryWrite",
    ];

    pub fn name(&self) -> &str {
        match self {
            Self::Int3 { .. } => "Int3",
            Self::DebugRegisters { .. } => "DebugRegisters",
            Self::PageProtection { .. } => "PageProtection",
            Self::PebField { .. } => "PebField",
            Self::RegisterOverride { .. } => "RegisterOverride",
            Self::MemoryWrite { .. } => "MemoryWrite",
            Self::Unknown { kind } => kind,
        }
    }
}

/// One `DIAG` line: something the producer could not record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedDiagnostic {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    #[serde(flatten)]
    pub kind: DiagnosticKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum DiagnosticKind {
    LostEvents {
        count: u64,
        reason: String,
    },
    HookFailed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api: Option<ApiRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        va: Option<Loc>,
        reason: String,
    },
    UnreadableArgument {
        call_id: u64,
        name: String,
        #[serde(default, with = "hex::option", skip_serializing_if = "Option::is_none")]
        address: Option<u64>,
    },
    Unreturned {
        call_id: u64,
        reason: String,
    },
    Note {
        code: String,
        message: String,
    },
    #[serde(skip)]
    Unknown {
        kind: String,
    },
}

impl DiagnosticKind {
    pub const KINDS: [&'static str; 5] = [
        "LostEvents",
        "HookFailed",
        "UnreadableArgument",
        "Unreturned",
        "Note",
    ];

    pub fn name(&self) -> &str {
        match self {
            Self::LostEvents { .. } => "LostEvents",
            Self::HookFailed { .. } => "HookFailed",
            Self::UnreadableArgument { .. } => "UnreadableArgument",
            Self::Unreturned { .. } => "Unreturned",
            Self::Note { .. } => "Note",
            Self::Unknown { kind } => kind,
        }
    }
}

/// x86-64 register ids for `STEP` writes and `RegisterOverride`. A write's
/// value is little-endian and 1 to 64 bytes: a 32-bit register uses the id of
/// its 64-bit parent with a 4-byte value, and a 32- or 64-byte value on an
/// `XMM` id is the YMM or ZMM register. Ids 0x100-0x1FF are reserved for
/// AArch64; readers keep ids they do not know.
pub mod reg {
    pub const RAX: u16 = 0;
    pub const RCX: u16 = 1;
    pub const RDX: u16 = 2;
    pub const RBX: u16 = 3;
    pub const RSP: u16 = 4;
    pub const RBP: u16 = 5;
    pub const RSI: u16 = 6;
    pub const RDI: u16 = 7;
    /// `R8` to `R15` are 8 to 15.
    pub const R8: u16 = 8;
    pub const RIP: u16 = 16;
    pub const RFLAGS: u16 = 17;
    pub const ES: u16 = 18;
    pub const CS: u16 = 19;
    pub const SS: u16 = 20;
    pub const DS: u16 = 21;
    pub const FS: u16 = 22;
    pub const GS: u16 = 23;
    pub const FS_BASE: u16 = 24;
    pub const GS_BASE: u16 = 25;
    /// `XMM0` to `XMM31` are 32 to 63.
    pub const XMM0: u16 = 32;
    /// `K0` to `K7` are 64 to 71.
    pub const K0: u16 = 64;
    /// `ST0`/`MM0` to `ST7`/`MM7` are 72 to 79 (10-byte values).
    pub const ST0: u16 = 72;
    pub const MXCSR: u16 = 80;

    pub fn name(id: u16) -> Option<String> {
        const GPR: [&str; 16] = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ];
        const FIXED: [&str; 10] = [
            "rip", "rflags", "es", "cs", "ss", "ds", "fs", "gs", "fs_base", "gs_base",
        ];
        Some(match id {
            0..=15 => GPR[usize::from(id)].to_owned(),
            16..=25 => FIXED[usize::from(id - 16)].to_owned(),
            32..=63 => format!("xmm{}", id - XMM0),
            64..=71 => format!("k{}", id - K0),
            72..=79 => format!("st{}", id - ST0),
            80 => "mxcsr".to_owned(),
            _ => return None,
        })
    }
}

/// One register write in a `STEP` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegWrite {
    pub reg: u16,
    /// Little-endian, 1 to 64 bytes.
    pub value: Vec<u8>,
}

/// One memory access in a `STEP` record; the access size is `value.len()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepMemory {
    pub addr: u64,
    pub rw: Access,
    pub value: Vec<u8>,
}

/// One executed instruction with its effects. `insn` holds the instruction
/// bytes (1 to 15), not a hash of them (master plan D47).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub seq: u64,
    pub tid: u32,
    pub va: u64,
    pub insn: Vec<u8>,
    pub reg_writes: Vec<RegWrite>,
    pub mem: Vec<StepMemory>,
}

impl Step {
    pub(crate) fn validate(&self) -> Result<(), FieldError> {
        check_range("insn", self.insn.len() as u64, 1, MAX_INSN_BYTES as u64)?;
        check_count("reg_writes", self.reg_writes.len(), MAX_STEP_REG_WRITES)?;
        check_count("mem", self.mem.len(), MAX_STEP_MEM)?;
        for write in &self.reg_writes {
            check_range(
                "reg_writes.value",
                write.value.len() as u64,
                1,
                MAX_STEP_VALUE_BYTES as u64,
            )?;
        }
        for access in &self.mem {
            check_range(
                "mem.value",
                access.value.len() as u64,
                1,
                MAX_STEP_VALUE_BYTES as u64,
            )?;
            if access.rw.code().is_none() {
                return Err(FieldError::Invalid {
                    field: "mem.rw",
                    reason: "a STEP access must be read, write or execute",
                });
            }
        }
        Ok(())
    }

    /// Appends `body_len u16 | body` (layout in `docs/trace-format.md`).
    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), FieldError> {
        self.validate()?;
        let mut body = Vec::with_capacity(STEP_FIXED_BYTES + self.insn.len());
        body.extend_from_slice(&self.seq.to_le_bytes());
        body.extend_from_slice(&self.tid.to_le_bytes());
        body.extend_from_slice(&self.va.to_le_bytes());
        body.push(self.insn.len() as u8);
        body.extend_from_slice(&self.insn);
        body.push(self.reg_writes.len() as u8);
        for write in &self.reg_writes {
            body.extend_from_slice(&write.reg.to_le_bytes());
            body.push(write.value.len() as u8);
            body.extend_from_slice(&write.value);
        }
        body.push(self.mem.len() as u8);
        for access in &self.mem {
            body.extend_from_slice(&access.addr.to_le_bytes());
            body.push(access.rw.code().unwrap_or_default());
            body.push(access.value.len() as u8);
            body.extend_from_slice(&access.value);
        }
        // Bounded by the checks above: a body is at most 6,694 bytes.
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(&body);
        Ok(())
    }

    /// Decodes one body. Bytes after the known fields are a newer minor
    /// version's extension and are ignored.
    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, &'static str> {
        let mut cursor = Cursor { bytes: body };
        let seq = cursor.u64()?;
        let tid = cursor.u32()?;
        let va = cursor.u64()?;
        let insn_len = usize::from(cursor.u8()?);
        if !(1..=MAX_INSN_BYTES).contains(&insn_len) {
            return Err("instruction length outside 1..=15");
        }
        let insn = cursor.take(insn_len)?.to_vec();
        let reg_count = usize::from(cursor.u8()?);
        if reg_count > MAX_STEP_REG_WRITES {
            return Err("too many register writes");
        }
        let mut reg_writes = Vec::with_capacity(reg_count);
        for _ in 0..reg_count {
            let reg = cursor.u16()?;
            let width = usize::from(cursor.u8()?);
            if !(1..=MAX_STEP_VALUE_BYTES).contains(&width) {
                return Err("register value width outside 1..=64");
            }
            reg_writes.push(RegWrite {
                reg,
                value: cursor.take(width)?.to_vec(),
            });
        }
        let mem_count = usize::from(cursor.u8()?);
        if mem_count > MAX_STEP_MEM {
            return Err("too many memory accesses");
        }
        let mut mem = Vec::with_capacity(mem_count);
        for _ in 0..mem_count {
            let addr = cursor.u64()?;
            let rw = Access::from_code(cursor.u8()?).ok_or("unknown memory access code")?;
            let size = usize::from(cursor.u8()?);
            if !(1..=MAX_STEP_VALUE_BYTES).contains(&size) {
                return Err("memory access size outside 1..=64");
            }
            mem.push(StepMemory {
                addr,
                rw,
                value: cursor.take(size)?.to_vec(),
            });
        }
        Ok(Self {
            seq,
            tid,
            va,
            insn,
            reg_writes,
            mem,
        })
    }
}

/// A bounds-checked little-endian reader over one record.
pub(crate) struct Cursor<'a> {
    pub(crate) bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let (head, rest) = self
            .bytes
            .split_at_checked(len)
            .ok_or("record ends inside a field")?;
        self.bytes = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, &'static str> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, &'static str> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, &'static str> {
        self.array().map(u64::from_le_bytes)
    }
}

/// A JSON-lines record with a bounds check shared by the writer and reader.
pub(crate) trait Record: Serialize + DeserializeOwned {
    fn validate(&self, limits: &Limits) -> Result<(), FieldError>;
}

/// A record with a `kind` tag and an `Unknown` fallback.
pub(crate) trait Tagged: Record {
    const KNOWN: &'static [&'static str];
    fn unknown(seq: Option<u64>, tid: Option<u32>, kind: String) -> Result<Self, &'static str>;
    fn is_unknown(&self) -> bool;
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    seq: Option<u64>,
    #[serde(default)]
    tid: Option<u32>,
    kind: String,
}

/// Longest reason text a reader diagnostic keeps from a parser error.
const MAX_REASON_BYTES: usize = 240;

pub(crate) fn bounded_reason(text: impl std::fmt::Display) -> String {
    let mut text = text.to_string();
    if text.len() > MAX_REASON_BYTES {
        let mut cut = MAX_REASON_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("...");
    }
    text
}

pub(crate) fn decode_record<T: Record>(line: &[u8], limits: &Limits) -> Result<T, String> {
    let value: T = serde_json::from_slice(line).map_err(bounded_reason)?;
    value.validate(limits).map_err(bounded_reason)?;
    Ok(value)
}

pub(crate) fn decode_tagged<T: Tagged>(line: &[u8], limits: &Limits) -> Result<T, String> {
    let envelope: Envelope = serde_json::from_slice(line).map_err(bounded_reason)?;
    if T::KNOWN.contains(&envelope.kind.as_str()) {
        return decode_record(line, limits);
    }
    check_text("kind", &envelope.kind, limits.string_bytes).map_err(bounded_reason)?;
    T::unknown(envelope.seq, envelope.tid, envelope.kind).map_err(str::to_owned)
}

fn check_api(api: &ApiRef, limits: &Limits) -> Result<(), FieldError> {
    check_text("api.library", &api.library, limits.string_bytes)?;
    check_text("api.symbol", &api.symbol, limits.string_bytes)
}

fn check_args(field: &'static str, args: &[ApiArg], limits: &Limits) -> Result<(), FieldError> {
    check_count(field, args.len(), MAX_API_ARGS)?;
    for arg in args {
        check_text("arg.name", &arg.name, limits.string_bytes)?;
        check_text("arg.ty", &arg.ty, limits.string_bytes)?;
        if let Some(decoded) = &arg.decoded {
            check_text("arg.decoded", decoded, limits.unicode_string_bytes)?;
        }
    }
    Ok(())
}

fn check_open(field: &'static str, text: &str, limits: &Limits) -> Result<(), FieldError> {
    check_text(field, text, limits.string_bytes)
}

impl Record for Module {
    fn validate(&self, limits: &Limits) -> Result<(), FieldError> {
        if let Some(path) = &self.path {
            check_text("path", path, limits.string_bytes)?;
        }
        check_count("evidence", self.evidence.len(), MAX_MATCH_EVIDENCE)?;
        for evidence in &self.evidence {
            check_open("evidence", evidence.as_str(), limits)?;
        }
        Ok(())
    }
}

impl Record for Thread {
    fn validate(&self, _limits: &Limits) -> Result<(), FieldError> {
        Ok(())
    }
}

impl Record for Event {
    fn validate(&self, limits: &Limits) -> Result<(), FieldError> {
        match &self.kind {
            EventKind::Exception { disposition, .. } => {
                check_open("disposition", disposition.as_str(), limits)
            }
            EventKind::ApiCall { api, args, .. } => {
                check_api(api, limits)?;
                check_args("args", args, limits)
            }
            EventKind::ApiReturn { out_args, .. } => check_args("out_args", out_args, limits),
            EventKind::MemoryOp { op, .. } => check_open("op", op.as_str(), limits),
            EventKind::MemoryAccess { rw, .. } => check_open("rw", rw.as_str(), limits),
            EventKind::ChildProcess { path, .. } => path
                .as_deref()
                .map_or(Ok(()), |path| check_text("path", path, limits.string_bytes)),
            EventKind::BreakpointHit {
                breakpoint, access, ..
            } => {
                check_open("breakpoint", breakpoint.as_str(), limits)?;
                access.as_ref().map_or(Ok(()), |access| {
                    check_open("access", access.as_str(), limits)
                })
            }
            EventKind::Stop { reason, budget, .. } => {
                check_open("reason", reason.as_str(), limits)?;
                budget.as_ref().map_or(Ok(()), |budget| {
                    check_open("budget", budget.as_str(), limits)
                })
            }
            EventKind::Unknown { kind } => check_text("kind", kind, limits.string_bytes),
            EventKind::ProcessStart { .. }
            | EventKind::ModuleLoad { .. }
            | EventKind::ModuleUnload { .. }
            | EventKind::ThreadStart { .. }
            | EventKind::ThreadExit { .. }
            | EventKind::Capture { .. } => Ok(()),
        }
    }
}

impl Tagged for Event {
    const KNOWN: &'static [&'static str] = &EventKind::KINDS;

    fn unknown(seq: Option<u64>, tid: Option<u32>, kind: String) -> Result<Self, &'static str> {
        Ok(Self {
            seq: seq.ok_or("event has no seq")?,
            tid,
            kind: EventKind::Unknown { kind },
        })
    }

    fn is_unknown(&self) -> bool {
        matches!(self.kind, EventKind::Unknown { .. })
    }
}

impl Record for Instrumentation {
    fn validate(&self, limits: &Limits) -> Result<(), FieldError> {
        match &self.kind {
            InstrumentationKind::PebField { field, .. } => {
                check_text("field", field, limits.string_bytes)
            }
            InstrumentationKind::Unknown { kind } => check_text("kind", kind, limits.string_bytes),
            _ => Ok(()),
        }
    }
}

impl Tagged for Instrumentation {
    const KNOWN: &'static [&'static str] = &InstrumentationKind::KINDS;

    fn unknown(seq: Option<u64>, tid: Option<u32>, kind: String) -> Result<Self, &'static str> {
        Ok(Self {
            seq: seq.ok_or("instrumentation record has no seq")?,
            tid,
            kind: InstrumentationKind::Unknown { kind },
        })
    }

    fn is_unknown(&self) -> bool {
        matches!(self.kind, InstrumentationKind::Unknown { .. })
    }
}

impl Record for RecordedDiagnostic {
    fn validate(&self, limits: &Limits) -> Result<(), FieldError> {
        let limit = limits.string_bytes;
        match &self.kind {
            DiagnosticKind::LostEvents { reason, .. }
            | DiagnosticKind::Unreturned { reason, .. } => check_text("reason", reason, limit),
            DiagnosticKind::HookFailed { api, reason, .. } => {
                if let Some(api) = api {
                    check_api(api, limits)?;
                }
                check_text("reason", reason, limit)
            }
            DiagnosticKind::UnreadableArgument { name, .. } => check_text("name", name, limit),
            DiagnosticKind::Note { code, message } => {
                check_text("code", code, limit)?;
                check_text("message", message, limit)
            }
            DiagnosticKind::Unknown { kind } => check_text("kind", kind, limit),
        }
    }
}

impl Tagged for RecordedDiagnostic {
    const KNOWN: &'static [&'static str] = &DiagnosticKind::KINDS;

    fn unknown(seq: Option<u64>, tid: Option<u32>, kind: String) -> Result<Self, &'static str> {
        Ok(Self {
            seq,
            tid,
            kind: DiagnosticKind::Unknown { kind },
        })
    }

    fn is_unknown(&self) -> bool {
        matches!(self.kind, DiagnosticKind::Unknown { .. })
    }
}

// What each record owns outside its inline size, for `Limits::decoded_bytes`.

impl HeapBytes for ApiRef {
    fn heap_bytes(&self) -> usize {
        self.library.len() + self.symbol.len()
    }
}

impl HeapBytes for ApiArg {
    fn heap_bytes(&self) -> usize {
        self.name.len() + self.ty.len() + self.decoded.heap_bytes()
    }
}

impl HeapBytes for Module {
    fn heap_bytes(&self) -> usize {
        self.path.heap_bytes() + self.evidence.heap_bytes()
    }
}

impl HeapBytes for Thread {
    fn heap_bytes(&self) -> usize {
        0
    }
}

impl HeapBytes for EventKind {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Exception { disposition, .. } => disposition.heap_bytes(),
            Self::ApiCall { api, args, .. } => api.heap_bytes() + args.heap_bytes(),
            Self::ApiReturn { out_args, .. } => out_args.heap_bytes(),
            Self::MemoryOp { op, .. } => op.heap_bytes(),
            Self::MemoryAccess { rw, .. } => rw.heap_bytes(),
            Self::ChildProcess { path, .. } => path.heap_bytes(),
            Self::BreakpointHit {
                breakpoint, access, ..
            } => breakpoint.heap_bytes() + access.heap_bytes(),
            Self::Stop { reason, budget, .. } => reason.heap_bytes() + budget.heap_bytes(),
            Self::Unknown { kind } => kind.len(),
            Self::ProcessStart { .. }
            | Self::ModuleLoad { .. }
            | Self::ModuleUnload { .. }
            | Self::ThreadStart { .. }
            | Self::ThreadExit { .. }
            | Self::Capture { .. } => 0,
        }
    }
}

impl HeapBytes for Event {
    fn heap_bytes(&self) -> usize {
        self.kind.heap_bytes()
    }
}

impl HeapBytes for Instrumentation {
    fn heap_bytes(&self) -> usize {
        match &self.kind {
            InstrumentationKind::PebField { field, .. } => field.len(),
            InstrumentationKind::Unknown { kind } => kind.len(),
            InstrumentationKind::Int3 { .. }
            | InstrumentationKind::DebugRegisters { .. }
            | InstrumentationKind::PageProtection { .. }
            | InstrumentationKind::RegisterOverride { .. }
            | InstrumentationKind::MemoryWrite { .. } => 0,
        }
    }
}

impl HeapBytes for RecordedDiagnostic {
    fn heap_bytes(&self) -> usize {
        match &self.kind {
            DiagnosticKind::LostEvents { reason, .. }
            | DiagnosticKind::Unreturned { reason, .. } => reason.len(),
            DiagnosticKind::HookFailed { api, reason, .. } => api.heap_bytes() + reason.len(),
            DiagnosticKind::UnreadableArgument { name, .. } => name.len(),
            DiagnosticKind::Note { code, message } => code.len() + message.len(),
            DiagnosticKind::Unknown { kind } => kind.len(),
        }
    }
}

impl HeapBytes for RegWrite {
    fn heap_bytes(&self) -> usize {
        self.value.heap_bytes()
    }
}

impl HeapBytes for StepMemory {
    fn heap_bytes(&self) -> usize {
        self.rw.heap_bytes() + self.value.heap_bytes()
    }
}

impl HeapBytes for Step {
    fn heap_bytes(&self) -> usize {
        self.insn.heap_bytes() + self.reg_writes.heap_bytes() + self.mem.heap_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc() -> Loc {
        Loc::in_module(0x1_4000_1000, 0, 0x1000)
    }

    fn arg(name: &str) -> ApiArg {
        ApiArg {
            name: name.to_owned(),
            ty: "DWORD".to_owned(),
            raw: 7,
            decoded: None,
            blob: None,
            size: None,
            handle_of: None,
        }
    }

    /// Expands the placeholders of a hand-written line: `LOC` is [`loc`] and
    /// `SEVENS`, `ONES` and `TWOS` are digests of that byte repeated.
    fn pinned(line: &str) -> String {
        line.replace("LOC", r#"{"va":"0x140001000","module":0,"rva":4096}"#)
            .replace("SEVENS", &"07".repeat(32))
            .replace("ONES", &"01".repeat(32))
            .replace("TWOS", &"02".repeat(32))
    }

    /// Every event kind with the line it must encode to, written by hand from
    /// `docs/trace-format.md` (hex-string addresses, omitted absent fields).
    fn sample_events() -> Vec<(EventKind, &'static str)> {
        let digest = Sha256Digest([7; 32]);
        vec![
            (
                EventKind::ProcessStart {
                    pid: 1,
                    module: Some(0),
                    entry: Some(loc()),
                },
                r#"{"seq":0,"tid":9,"kind":"ProcessStart","pid":1,"module":0,"entry":LOC}"#,
            ),
            (
                EventKind::ModuleLoad { module: 0 },
                r#"{"seq":1,"tid":9,"kind":"ModuleLoad","module":0}"#,
            ),
            (
                EventKind::ModuleUnload { module: 0 },
                r#"{"seq":2,"tid":9,"kind":"ModuleUnload","module":0}"#,
            ),
            (
                EventKind::ThreadStart { start: Some(loc()) },
                r#"{"seq":3,"tid":9,"kind":"ThreadStart","start":LOC}"#,
            ),
            (
                EventKind::ThreadExit { exit_code: Some(3) },
                r#"{"seq":4,"tid":9,"kind":"ThreadExit","exit_code":3}"#,
            ),
            (
                EventKind::Exception {
                    code: 0xC000_0005,
                    va: loc(),
                    first_chance: true,
                    disposition: Disposition::Passed,
                },
                r#"{"seq":5,"tid":9,"kind":"Exception","code":3221225477,"va":LOC,"first_chance":true,"disposition":"passed"}"#,
            ),
            (
                EventKind::ApiCall {
                    call_id: 1,
                    parent_call_id: Some(0),
                    api: ApiRef {
                        library: "ntdll.dll".to_owned(),
                        symbol: "NtWaitForSingleObject".to_owned(),
                    },
                    args: vec![
                        arg("Handle"),
                        ApiArg {
                            name: "Timeout".to_owned(),
                            ty: "PLARGE_INTEGER".to_owned(),
                            raw: 0x1_0000_0000_0010,
                            decoded: Some("INFINITE".to_owned()),
                            blob: Some(digest),
                            size: Some(16),
                            handle_of: Some(4),
                        },
                    ],
                    caller: loc(),
                },
                concat!(
                    r#"{"seq":6,"tid":9,"kind":"ApiCall","call_id":1,"parent_call_id":0,"#,
                    r#""api":{"library":"ntdll.dll","symbol":"NtWaitForSingleObject"},"#,
                    r#""args":[{"name":"Handle","ty":"DWORD","raw":"0x7"},"#,
                    r#"{"name":"Timeout","ty":"PLARGE_INTEGER","raw":"0x1000000000010","#,
                    r#""decoded":"INFINITE","blob":"SEVENS","size":16,"handle_of":4}],"caller":LOC}"#,
                ),
            ),
            (
                EventKind::ApiReturn {
                    call_id: 1,
                    ret: u64::MAX,
                    out_args: vec![arg("Out")],
                },
                r#"{"seq":7,"tid":9,"kind":"ApiReturn","call_id":1,"ret":"0xffffffffffffffff","out_args":[{"name":"Out","ty":"DWORD","raw":"0x7"}]}"#,
            ),
            (
                EventKind::MemoryOp {
                    op: MemoryOpKind::Protect,
                    pid: 1,
                    base: 0x7FF6_0000_1000,
                    size: 0x1000,
                    old: Some(4),
                    new: Some(0x20),
                },
                r#"{"seq":8,"tid":9,"kind":"MemoryOp","op":"protect","pid":1,"base":"0x7ff600001000","size":4096,"old":4,"new":32}"#,
            ),
            (
                EventKind::MemoryAccess {
                    va: 0x2000,
                    size: 8,
                    rw: Access::Read,
                    pc: loc(),
                },
                r#"{"seq":9,"tid":9,"kind":"MemoryAccess","va":"0x2000","size":8,"rw":"read","pc":LOC}"#,
            ),
            (
                EventKind::ChildProcess {
                    pid: 2,
                    parent_pid: 1,
                    path: Some("child.exe".to_owned()),
                },
                r#"{"seq":10,"tid":9,"kind":"ChildProcess","pid":2,"parent_pid":1,"path":"child.exe"}"#,
            ),
            (
                EventKind::BreakpointHit {
                    id: 4,
                    breakpoint: BreakpointKind::Page,
                    va: loc(),
                    access: Some(Access::Execute),
                    fault_va: Some(0x1_4000_1004),
                },
                r#"{"seq":11,"tid":9,"kind":"BreakpointHit","id":4,"breakpoint":"page","va":LOC,"access":"execute","fault_va":"0x140001004"}"#,
            ),
            (
                EventKind::Capture {
                    artifact_sha256: digest,
                },
                r#"{"seq":12,"tid":9,"kind":"Capture","artifact_sha256":"SEVENS"}"#,
            ),
            (
                EventKind::Stop {
                    reason: StopReason::Budget,
                    exit_code: None,
                    budget: Some(BudgetKind::Steps),
                },
                r#"{"seq":13,"tid":9,"kind":"Stop","reason":"budget","budget":"steps"}"#,
            ),
        ]
    }

    #[test]
    fn every_event_kind_matches_its_pinned_json_line() {
        let samples = sample_events();
        let names: Vec<&str> = samples.iter().map(|(kind, _)| kind.name()).collect();
        assert_eq!(names, EventKind::KINDS);
        for (seq, (kind, line)) in samples.into_iter().enumerate() {
            let event = Event {
                seq: seq as u64,
                tid: Some(9),
                kind,
            };
            let line = pinned(line);
            assert_eq!(serde_json::to_string(&event).unwrap(), line);
            let read: Event = decode_tagged(line.as_bytes(), &Limits::default()).unwrap();
            assert_eq!(read, event, "{line}");
        }
    }

    #[test]
    fn instrumentation_and_diagnostic_kinds_match_their_pinned_json_lines() {
        let inst = [
            (
                InstrumentationKind::Int3 {
                    va: loc(),
                    set: true,
                    original_sha256: Some(Sha256Digest([1; 32])),
                },
                r#"{"seq":5,"kind":"Int3","va":LOC,"set":true,"original_sha256":"ONES"}"#,
            ),
            (
                InstrumentationKind::DebugRegisters {
                    dr0: 0x1_4000_1000,
                    dr1: 0x2,
                    dr2: 0x30,
                    dr3: 0xFFFF_8000_0000_0000,
                    dr7: 0x401,
                },
                r#"{"seq":5,"kind":"DebugRegisters","dr0":"0x140001000","dr1":"0x2","dr2":"0x30","dr3":"0xffff800000000000","dr7":"0x401"}"#,
            ),
            (
                InstrumentationKind::PageProtection {
                    base: 0x7FF6_0000_1000,
                    size: 0x1000,
                    old: 0x40,
                    new: 0x20,
                },
                r#"{"seq":5,"kind":"PageProtection","base":"0x7ff600001000","size":4096,"old":64,"new":32}"#,
            ),
            (
                InstrumentationKind::PebField {
                    field: "BeingDebugged".to_owned(),
                    offset: 2,
                    old: 1,
                    new: 0,
                },
                r#"{"seq":5,"kind":"PebField","field":"BeingDebugged","offset":2,"old":"0x1","new":"0x0"}"#,
            ),
            (
                InstrumentationKind::RegisterOverride {
                    reg: reg::RAX,
                    old: 0xC000_0353,
                    new: 0x1_0000_0000,
                },
                r#"{"seq":5,"kind":"RegisterOverride","reg":0,"old":"0xc0000353","new":"0x100000000"}"#,
            ),
            (
                InstrumentationKind::MemoryWrite {
                    va: loc(),
                    size: 2,
                    original_sha256: Sha256Digest([1; 32]),
                    new_sha256: Sha256Digest([2; 32]),
                },
                r#"{"seq":5,"kind":"MemoryWrite","va":LOC,"size":2,"original_sha256":"ONES","new_sha256":"TWOS"}"#,
            ),
        ];
        let names: Vec<&str> = inst.iter().map(|(kind, _)| kind.name()).collect();
        assert_eq!(names, InstrumentationKind::KINDS);
        for (kind, line) in inst {
            let record = Instrumentation {
                seq: 5,
                tid: None,
                kind,
            };
            let line = pinned(line);
            assert_eq!(serde_json::to_string(&record).unwrap(), line);
            let read: Instrumentation = decode_tagged(line.as_bytes(), &Limits::default()).unwrap();
            assert_eq!(read, record, "{line}");
        }
        let diag = [
            (
                DiagnosticKind::LostEvents {
                    count: 3,
                    reason: "queue full".to_owned(),
                },
                r#"{"tid":1,"kind":"LostEvents","count":3,"reason":"queue full"}"#,
            ),
            (
                DiagnosticKind::HookFailed {
                    api: Some(ApiRef {
                        library: "kernel32.dll".to_owned(),
                        symbol: "CreateFileW".to_owned(),
                    }),
                    va: Some(loc()),
                    reason: "unreadable".to_owned(),
                },
                r#"{"tid":1,"kind":"HookFailed","api":{"library":"kernel32.dll","symbol":"CreateFileW"},"va":LOC,"reason":"unreadable"}"#,
            ),
            (
                DiagnosticKind::UnreadableArgument {
                    call_id: 2,
                    name: "lpFileName".to_owned(),
                    address: Some(0x7FF6_0000_0010),
                },
                r#"{"tid":1,"kind":"UnreadableArgument","call_id":2,"name":"lpFileName","address":"0x7ff600000010"}"#,
            ),
            (
                DiagnosticKind::Unreturned {
                    call_id: 2,
                    reason: "thread_exit".to_owned(),
                },
                r#"{"tid":1,"kind":"Unreturned","call_id":2,"reason":"thread_exit"}"#,
            ),
            (
                DiagnosticKind::Note {
                    code: "local.no_revert".to_owned(),
                    message: "no revert".to_owned(),
                },
                r#"{"tid":1,"kind":"Note","code":"local.no_revert","message":"no revert"}"#,
            ),
        ];
        let names: Vec<&str> = diag.iter().map(|(kind, _)| kind.name()).collect();
        assert_eq!(names, DiagnosticKind::KINDS);
        for (kind, line) in diag {
            let record = RecordedDiagnostic {
                seq: None,
                tid: Some(1),
                kind,
            };
            let line = pinned(line);
            assert_eq!(serde_json::to_string(&record).unwrap(), line);
            let read: RecordedDiagnostic =
                decode_tagged(line.as_bytes(), &Limits::default()).unwrap();
            assert_eq!(read, record, "{line}");
        }
        // Optional fields that are absent are omitted, and read back as None.
        let bare: RecordedDiagnostic =
            decode_tagged(br#"{"kind":"HookFailed","reason":"r"}"#, &Limits::default()).unwrap();
        assert_eq!(
            bare.kind,
            DiagnosticKind::HookFailed {
                api: None,
                va: None,
                reason: "r".to_owned()
            }
        );
    }

    #[test]
    fn decoded_size_counts_what_each_record_owns() {
        use crate::trace::format::decoded_bytes;
        use std::mem::size_of;
        // Lengths below are counted by hand from the literals.
        let module = Module {
            index: 0,
            base: 0x1000,
            size: 0x1000,
            path: Some(r"C:\a.dll".to_owned()), // 8 bytes
            timestamp: None,
            size_of_image: None,
            checksum: None,
            header_sha256: None,
            file_sha256: None,
            evidence: vec![
                MatchEvidence::HeaderSha256,
                MatchEvidence::Other("custom".to_owned()), // 6 bytes
            ],
        };
        assert_eq!(
            decoded_bytes(&module),
            (size_of::<Module>() + 8 + 2 * size_of::<MatchEvidence>() + 6) as u64
        );
        let call = Event {
            seq: 1,
            tid: None,
            kind: EventKind::ApiCall {
                call_id: 1,
                parent_call_id: None,
                api: ApiRef {
                    library: "ntdll.dll".to_owned(), // 9
                    symbol: "NtClose".to_owned(),    // 7
                },
                args: vec![
                    arg("Handle"), // 6 + "DWORD" 5
                    ApiArg {
                        decoded: Some("INFINITE".to_owned()), // 8
                        ..arg("Timeout")                      // 7 + 5
                    },
                ],
                caller: loc(),
            },
        };
        assert_eq!(
            decoded_bytes(&call),
            (size_of::<Event>() + 9 + 7 + 2 * size_of::<ApiArg>() + 11 + 20) as u64
        );
        let other = Event {
            seq: 2,
            tid: None,
            kind: EventKind::Stop {
                reason: StopReason::Other("vanished".to_owned()), // 8
                exit_code: None,
                budget: Some(BudgetKind::Other("io".to_owned())), // 2
            },
        };
        assert_eq!(decoded_bytes(&other), (size_of::<Event>() + 10) as u64);
        // insn 6 bytes; register values of 8 and 16 bytes; one 4-byte access.
        assert_eq!(
            decoded_bytes(&sample_step()),
            (size_of::<Step>() + 6 + 2 * size_of::<RegWrite>() + 24 + size_of::<StepMemory>() + 4)
                as u64
        );
        let peb = Instrumentation {
            seq: 1,
            tid: None,
            kind: InstrumentationKind::PebField {
                field: "BeingDebugged".to_owned(), // 13
                offset: 2,
                old: 1,
                new: 0,
            },
        };
        assert_eq!(
            decoded_bytes(&peb),
            (size_of::<Instrumentation>() + 13) as u64
        );
        let hook = RecordedDiagnostic {
            seq: None,
            tid: None,
            kind: DiagnosticKind::HookFailed {
                api: Some(ApiRef {
                    library: "k32".to_owned(),  // 3
                    symbol: "Sleep".to_owned(), // 5
                }),
                va: None,
                reason: "busy".to_owned(), // 4
            },
        };
        assert_eq!(
            decoded_bytes(&hook),
            (size_of::<RecordedDiagnostic>() + 12) as u64
        );
        let thread = Thread {
            tid: 1,
            start: Some(loc()),
            teb: Some(0x1000),
            created_seq: None,
            exited_seq: None,
        };
        assert_eq!(decoded_bytes(&thread), size_of::<Thread>() as u64);
    }

    #[test]
    fn unknown_kinds_decode_to_unknown() {
        let limits = Limits::default();
        let event: Event = decode_tagged(
            br#"{"seq":4,"tid":2,"kind":"KernelIoctl","code":5}"#,
            &limits,
        )
        .unwrap();
        assert_eq!(
            event,
            Event {
                seq: 4,
                tid: Some(2),
                kind: EventKind::Unknown {
                    kind: "KernelIoctl".to_owned()
                },
            }
        );
        assert!(event.is_unknown());
        assert!(decode_tagged::<Event>(br#"{"kind":"KernelIoctl"}"#, &limits).is_err());
        let inst: Instrumentation =
            decode_tagged(br#"{"seq":1,"kind":"Hypercall"}"#, &limits).unwrap();
        assert!(inst.is_unknown());
        let diag: RecordedDiagnostic = decode_tagged(br#"{"kind":"Future"}"#, &limits).unwrap();
        assert_eq!(diag.kind.name(), "Future");
        let long = format!(r#"{{"seq":1,"kind":"{}"}}"#, "K".repeat(521));
        assert!(decode_tagged::<Event>(long.as_bytes(), &limits).is_err());
    }

    #[test]
    fn known_kind_with_bad_fields_is_rejected_not_unknown() {
        let limits = Limits::default();
        assert!(decode_tagged::<Event>(br#"{"seq":1,"kind":"ModuleLoad"}"#, &limits).is_err());
        assert!(
            decode_tagged::<Event>(br#"{"seq":1,"kind":"MemoryAccess","va":4096,"size":1,"rw":"read","pc":{"va":"0x1"}}"#, &limits)
                .is_err(),
            "addresses are hex strings"
        );
        let newer: Event = decode_tagged(
            br#"{"seq":1,"kind":"ModuleLoad","module":3,"added_in_1_1":true}"#,
            &limits,
        )
        .unwrap();
        assert_eq!(newer.kind, EventKind::ModuleLoad { module: 3 });
    }

    #[test]
    fn string_limits_apply_per_field() {
        let limits = Limits::default();
        let mut call = Event {
            seq: 1,
            tid: None,
            kind: EventKind::ApiCall {
                call_id: 1,
                parent_call_id: None,
                api: ApiRef {
                    library: "k".repeat(520),
                    symbol: "CreateFileW".to_owned(),
                },
                args: vec![ApiArg {
                    decoded: Some("d".repeat(2048)),
                    ..arg("lpFileName")
                }],
                caller: loc(),
            },
        };
        assert_eq!(call.validate(&limits), Ok(()));
        if let EventKind::ApiCall { api, .. } = &mut call.kind {
            api.library.push('k');
        }
        assert!(matches!(
            call.validate(&limits),
            Err(FieldError::TooLong {
                field: "api.library",
                len: 521,
                limit: 520
            })
        ));
        if let EventKind::ApiCall { api, args, .. } = &mut call.kind {
            api.library.pop();
            args[0].decoded.as_mut().unwrap().push('d');
        }
        assert!(matches!(
            call.validate(&limits),
            Err(FieldError::TooLong {
                field: "arg.decoded",
                len: 2049,
                limit: 2048
            })
        ));
        if let EventKind::ApiCall { args, .. } = &mut call.kind {
            args[0].decoded = None;
            args.resize(MAX_API_ARGS + 1, arg("x"));
        }
        assert!(matches!(
            call.validate(&limits),
            Err(FieldError::TooMany { field: "args", .. })
        ));
    }

    fn sample_step() -> Step {
        Step {
            seq: 0x0102,
            tid: 0x0304,
            va: 0x1_4000_1020,
            insn: vec![0xC7, 0x00, 0x78, 0x56, 0x34, 0x12],
            reg_writes: vec![
                RegWrite {
                    reg: reg::RIP,
                    value: 0x1_4000_1026u64.to_le_bytes().to_vec(),
                },
                RegWrite {
                    reg: reg::XMM0 + 1,
                    value: (0..16).collect(),
                },
            ],
            mem: vec![StepMemory {
                addr: 0x2A_0000,
                rw: Access::Write,
                value: vec![0x78, 0x56, 0x34, 0x12],
            }],
        }
    }

    #[test]
    fn step_encoding_is_pinned() {
        let mut expected = Vec::new();
        let body_len: u16 =
            8 + 4 + 8 + 1 + 6 + 1 + (2 + 1 + 8) + (2 + 1 + 16) + 1 + (8 + 1 + 1 + 4);
        expected.extend_from_slice(&body_len.to_le_bytes());
        expected.extend_from_slice(&[0x02, 0x01, 0, 0, 0, 0, 0, 0]); // seq
        expected.extend_from_slice(&[0x04, 0x03, 0, 0]); // tid
        expected.extend_from_slice(&[0x20, 0x10, 0x00, 0x40, 0x01, 0, 0, 0]); // va
        expected.extend_from_slice(&[6, 0xC7, 0x00, 0x78, 0x56, 0x34, 0x12]); // insn
        expected.push(2); // register writes
        expected.extend_from_slice(&[16, 0, 8, 0x26, 0x10, 0x00, 0x40, 0x01, 0, 0, 0]);
        expected.extend_from_slice(&[33, 0, 16]);
        expected.extend(0u8..16);
        expected.push(1); // memory accesses
        expected.extend_from_slice(&[
            0x00, 0x00, 0x2A, 0, 0, 0, 0, 0, 1, 4, 0x78, 0x56, 0x34, 0x12,
        ]);

        let mut encoded = Vec::new();
        sample_step().encode(&mut encoded).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(Step::decode_body(&expected[2..]).unwrap(), sample_step());
    }

    #[test]
    fn step_bounds_are_enforced_on_both_sides() {
        let mut out = Vec::new();
        for insn in [vec![], vec![0x90; 16]] {
            let step = Step {
                insn,
                ..sample_step()
            };
            assert!(matches!(
                step.encode(&mut out),
                Err(FieldError::OutOfRange { field: "insn", .. })
            ));
        }
        let mut wide = sample_step();
        wide.reg_writes[0].value = vec![0; 65];
        assert!(wide.encode(&mut out).is_err());
        let mut odd = sample_step();
        odd.mem[0].rw = Access::Other("prefetch".to_owned());
        assert!(odd.encode(&mut out).is_err());
        assert!(out.is_empty());

        let mut body = Vec::new();
        sample_step().encode(&mut body).unwrap();
        let body = &body[2..];
        // insn_len byte sits after seq, tid and va.
        for bad in [0u8, 16] {
            let mut copy = body.to_vec();
            copy[20] = bad;
            assert_eq!(
                Step::decode_body(&copy),
                Err("instruction length outside 1..=15")
            );
        }
        for cut in 0..body.len() {
            assert!(Step::decode_body(&body[..cut]).is_err(), "cut at {cut}");
        }
        let mut extended = body.to_vec();
        extended.extend_from_slice(b"future");
        assert_eq!(Step::decode_body(&extended).unwrap(), sample_step());
    }

    #[test]
    fn register_names_cover_the_table() {
        assert_eq!(reg::name(reg::RAX).as_deref(), Some("rax"));
        assert_eq!(reg::name(reg::R8 + 7).as_deref(), Some("r15"));
        assert_eq!(reg::name(reg::RIP).as_deref(), Some("rip"));
        assert_eq!(reg::name(reg::GS_BASE).as_deref(), Some("gs_base"));
        assert_eq!(reg::name(reg::XMM0 + 31).as_deref(), Some("xmm31"));
        assert_eq!(reg::name(reg::K0 + 7).as_deref(), Some("k7"));
        assert_eq!(reg::name(reg::ST0 + 7).as_deref(), Some("st7"));
        assert_eq!(reg::name(reg::MXCSR).as_deref(), Some("mxcsr"));
        assert_eq!(reg::name(26), None);
        assert_eq!(reg::name(0x100), None);
    }
}
