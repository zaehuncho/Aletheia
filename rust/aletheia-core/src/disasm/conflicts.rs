//! Report-only decoding conflicts and computed transfers (T03-P3).
//!
//! [`find_conflicts`] reads an already-decoded `disasm::Instruction` list and
//! changes nothing: no traversal, no IR, no existing output. Every entry is
//! decoded again from its own bytes with iced-x86; an entry whose bytes do not
//! decode to exactly `size` bytes, or whose end overflows, is ignored and
//! counted. Branch edges and stack effects come from that decode, never from
//! the entry's text fields.
//!
//! Two reports come out:
//!
//! - **Decoding conflicts.** Two decodings overlap exactly when one starts
//!   strictly inside the other. For every decoding `B` that starts inside one
//!   or more earlier decodings, one [`DecodingConflict`] lists `B` and those
//!   decodings, so every overlapping pair appears in exactly one conflict
//!   (the one keyed by its later start).
//! - **Computed transfers.** `call L; L': pop r` where only the call reaches
//!   the `pop` ([`ComputedTransferKind::CallPop`]), `push X; ret` where `X`
//!   is a proved constant ([`ComputedTransferKind::PushRet`]), and the
//!   return-slot overwrite `mov [rsp], X; ret` with `X` a proved constant
//!   ([`ComputedTransferKind::ReturnSlotOverwrite`], T03 section 4.4).
//!
//! Stack balance. Before the `ret`, the straight-line window may move RSP by
//! pushes, pops, `add`/`sub rsp, imm`, and `lea rsp, [rsp+d]`; their deltas
//! are summed. The transfer is reported only when the `ret` leaves nothing
//! that the window pushed on the stack (otherwise it is a call in disguise).
//! Any other RSP write (`mov rsp, rbp`, `and rsp, -16`, `pop rsp`) sets a new
//! stack whose depth is unknown, and the count restarts after it.
//!
//! "Proved" is relative to the edges the list shows: indirect branches into
//! the middle of a recognized sequence cannot be seen here. Every scan is
//! bounded by [`ConflictLimits`] and the fixed x86 instruction length; a hit
//! budget is reported as a [`ConflictDiagnostic`], never a panic.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction as IcedInsn, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use super::Instruction;

/// Default conflict budget per traversal (suite plan T03 section 4.8).
pub const DEFAULT_MAX_CONFLICTS: usize = 1_024;
/// Default number of decodings kept for one byte (suite plan T03 section 4.8).
pub const DEFAULT_MAX_DECODINGS_PER_BYTE: usize = 4;
/// Architectural x86 instruction length limit.
const MAX_X86_INSTRUCTION_LEN: usize = 15;
/// Straight-line instructions examined backwards from one `ret`.
const MAX_TRANSFER_WINDOW: usize = 64;

/// Resource ceilings for [`find_conflicts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictLimits {
    /// 32 or 64; anything else gives [`ConflictDiagnostic::UnsupportedBitness`].
    pub bitness: u32,
    /// Input entries examined, in input order.
    pub max_instructions: usize,
    /// Conflicts reported; the scan stops at the next conflict.
    pub max_conflicts: usize,
    /// Decodings kept in one conflict (all of them cover the conflict's last
    /// start byte). Values below 2 are treated as 2.
    pub max_decodings_per_byte: usize,
    /// Predecessors kept per conflict (the lowest addresses).
    pub max_reached_from: usize,
    /// Computed transfers reported; the scan stops at the next one.
    pub max_transfers: usize,
}

impl Default for ConflictLimits {
    fn default() -> Self {
        Self {
            bitness: 64,
            max_instructions: 100_000,
            max_conflicts: DEFAULT_MAX_CONFLICTS,
            max_decodings_per_byte: DEFAULT_MAX_DECODINGS_PER_BYTE,
            max_reached_from: 64,
            max_transfers: 1_024,
        }
    }
}

/// Bytes covered by the decodings of one conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRange {
    /// Lowest decoding start (inclusive).
    pub start: u64,
    /// Highest decoding end (exclusive).
    pub end: u64,
}

/// Decodings that share bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodingConflict {
    pub range: ConflictRange,
    /// Sorted decoding starts, at least two. The last one starts strictly
    /// inside every other one.
    pub decodings: Vec<u64>,
    /// Sorted addresses of instructions in the list whose direct branch or
    /// fall-through reaches one of `decodings`.
    pub reached_from: Vec<u64>,
    /// More decodings covered the last start byte than the per-byte limit;
    /// the nearest ones were kept.
    pub decodings_truncated: bool,
    /// More predecessors existed than `max_reached_from`.
    pub reached_from_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputedTransferKind {
    /// `call L` where the instruction at `L` is `pop r` reached only by that
    /// call: execution continues at `L` and `r` receives the call's end.
    CallPop,
    /// `push X; ret` with `X` a proved constant, no stack or memory write
    /// between them, and no data left pushed in the straight-line window.
    PushRet,
    /// `mov [rsp], X; ret` (a stack-width store to the return slot, default
    /// segment, no index or displacement) with `X` an immediate or a proved
    /// constant, no stack or memory write between them, and no data left
    /// pushed in the straight-line window below the overwritten slot.
    ReturnSlotOverwrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRole {
    /// The direct call; `value` is the return address it pushes.
    Call,
    /// The `pop r`; `value` is what `r` receives.
    Pop,
    /// The instruction that made the pushed register a constant.
    ConstantDefinition,
    /// The `push`; `value` is the pushed target.
    Push,
    /// The `mov [rsp], X`; `value` is the target written to the return slot.
    ReturnSlotWrite,
    /// The `ret` that pops the target.
    Ret,
}

/// One instruction backing a computed transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferEvidence {
    pub address: u64,
    #[serde(with = "super::hex_bytes")]
    pub bytes: Vec<u8>,
    pub role: EvidenceRole,
    /// Lower-case register name, when the role involves one.
    pub register: Option<String>,
    pub value: Option<u64>,
}

/// A transfer whose target is computed through the stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputedTransfer {
    /// The transferring instruction: the `call` or the `ret`.
    pub source_va: u64,
    /// Where execution continues.
    pub target_va: u64,
    pub kind: ComputedTransferKind,
    pub evidence: Vec<TransferEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConflictDiagnostic {
    UnsupportedBitness {
        bitness: u32,
    },
    /// The input had more entries than `max_instructions`; the rest were not read.
    InstructionBudget {
        limit: usize,
    },
    /// The conflict scan stopped; see `ConflictReport::conflict_scan_stopped_at`.
    ConflictBudget {
        limit: usize,
    },
    /// At least one conflict dropped decodings.
    DecodingsPerByte {
        limit: usize,
    },
    /// At least one conflict dropped predecessors.
    ReachedFromBudget {
        limit: usize,
    },
    /// The transfer scan stopped; see `ConflictReport::transfer_scan_stopped_at`.
    TransferBudget {
        limit: usize,
    },
}

/// Result of [`find_conflicts`]. Each diagnostic kind appears at most once.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConflictReport {
    /// Ordered by the last decoding start.
    pub conflicts: Vec<DecodingConflict>,
    /// Ordered by `(source_va, target_va, kind)`.
    pub computed_transfers: Vec<ComputedTransfer>,
    pub instructions_examined: usize,
    /// Entries whose bytes do not decode to `size` bytes, or whose end overflows.
    pub instructions_ignored: usize,
    /// Entries dropped because an earlier one (by address, then bytes) has
    /// the same address.
    pub duplicate_addresses: usize,
    /// Start of the first decoding not examined once the conflict budget was hit.
    pub conflict_scan_stopped_at: Option<u64>,
    /// Address of the first transfer not reported once the transfer budget was hit.
    pub transfer_scan_stopped_at: Option<u64>,
    pub diagnostics: Vec<ConflictDiagnostic>,
}

impl ConflictReport {
    fn diagnose(&mut self, diagnostic: ConflictDiagnostic) {
        if !self.diagnostics.contains(&diagnostic) {
            self.diagnostics.push(diagnostic);
        }
    }
}

/// Report overlapping decodings and call/pop, push/ret computed transfers in
/// `instructions`. The input may be unsorted and may hold duplicates or
/// malformed entries; see the module documentation.
pub fn find_conflicts(instructions: &[Instruction], limits: ConflictLimits) -> ConflictReport {
    let mut report = ConflictReport::default();
    let Some(stack) = StackWidth::new(limits.bitness) else {
        report.diagnose(ConflictDiagnostic::UnsupportedBitness {
            bitness: limits.bitness,
        });
        return report;
    };
    let decoded = prepare(instructions, limits, stack.bitness, &mut report);
    let edges = Edges::build(&decoded);
    find_overlaps(&decoded, &edges, limits, &mut report);
    let mut factory = InstructionInfoFactory::new();
    find_transfers(&decoded, &edges, stack, limits, &mut factory, &mut report);
    report
}

#[derive(Debug, Clone, Copy)]
struct StackWidth {
    bitness: u32,
    bytes: u64,
    mask: u64,
}

impl StackWidth {
    fn new(bitness: u32) -> Option<Self> {
        match bitness {
            64 => Some(Self {
                bitness,
                bytes: 8,
                mask: u64::MAX,
            }),
            32 => Some(Self {
                bitness,
                bytes: 4,
                mask: 0xFFFF_FFFF,
            }),
            _ => None,
        }
    }
}

struct Decoded<'a> {
    source: &'a Instruction,
    insn: IcedInsn,
    start: u64,
    end: u64,
}

fn prepare<'a>(
    instructions: &'a [Instruction],
    limits: ConflictLimits,
    bitness: u32,
    report: &mut ConflictReport,
) -> Vec<Decoded<'a>> {
    if instructions.len() > limits.max_instructions {
        report.diagnose(ConflictDiagnostic::InstructionBudget {
            limit: limits.max_instructions,
        });
    }
    let mut decoded = Vec::with_capacity(instructions.len().min(limits.max_instructions));
    for source in instructions.iter().take(limits.max_instructions) {
        report.instructions_examined += 1;
        match redecode(source, bitness) {
            Some(entry) => decoded.push(entry),
            None => report.instructions_ignored += 1,
        }
    }
    decoded.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.source.bytes.cmp(&b.source.bytes))
    });
    let before = decoded.len();
    decoded.dedup_by(|later, earlier| later.start == earlier.start);
    report.duplicate_addresses = before - decoded.len();
    decoded
}

fn redecode(source: &Instruction, bitness: u32) -> Option<Decoded<'_>> {
    let len = source.bytes.len();
    if len == 0 || len > MAX_X86_INSTRUCTION_LEN || source.size as usize != len {
        return None;
    }
    let end = source.address.checked_add(len as u64)?;
    let mut decoder =
        Decoder::with_ip(bitness, &source.bytes, source.address, DecoderOptions::NONE);
    let mut insn = IcedInsn::default();
    decoder.decode_out(&mut insn);
    if insn.is_invalid() || insn.len() != len {
        return None;
    }
    Some(Decoded {
        source,
        insn,
        start: source.address,
        end,
    })
}

fn find_index(decoded: &[Decoded<'_>], address: u64) -> Option<usize> {
    decoded.binary_search_by_key(&address, |d| d.start).ok()
}

/// Direct branch and fall-through edges among the decoded instructions.
/// Source lists are sorted because `decoded` is.
struct Edges {
    branch_into: BTreeMap<u64, Vec<u64>>,
    fall_into: BTreeMap<u64, Vec<u64>>,
}

impl Edges {
    fn build(decoded: &[Decoded<'_>]) -> Self {
        let mut branch_into = BTreeMap::<u64, Vec<u64>>::new();
        let mut fall_into = BTreeMap::<u64, Vec<u64>>::new();
        for entry in decoded {
            if let Some(target) = direct_target(&entry.insn) {
                branch_into.entry(target).or_default().push(entry.start);
            }
            if falls_through(&entry.insn) {
                fall_into.entry(entry.end).or_default().push(entry.start);
            }
        }
        Self {
            branch_into,
            fall_into,
        }
    }

    fn branches(&self, address: u64) -> &[u64] {
        self.branch_into.get(&address).map_or(&[], Vec::as_slice)
    }

    fn falls(&self, address: u64) -> &[u64] {
        self.fall_into.get(&address).map_or(&[], Vec::as_slice)
    }
}

fn direct_target(insn: &IcedInsn) -> Option<u64> {
    let branching = matches!(
        insn.flow_control(),
        FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch
            | FlowControl::Call
            | FlowControl::XbeginXabortXend
    );
    let near = insn.op_count() > 0
        && matches!(
            insn.op_kind(0),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
    (branching && near).then(|| insn.near_branch_target())
}

fn falls_through(insn: &IcedInsn) -> bool {
    matches!(
        insn.flow_control(),
        FlowControl::Next
            | FlowControl::ConditionalBranch
            | FlowControl::Call
            | FlowControl::IndirectCall
            | FlowControl::Interrupt
            | FlowControl::XbeginXabortXend
    )
}

fn find_overlaps(
    decoded: &[Decoded<'_>],
    edges: &Edges,
    limits: ConflictLimits,
    report: &mut ConflictReport,
) {
    let keep = limits.max_decodings_per_byte.max(2) - 1;
    let mut containers = Vec::with_capacity(MAX_X86_INSTRUCTION_LEN);
    for (index, inner) in decoded.iter().enumerate() {
        // Starts are unique and an instruction is at most 15 bytes, so only
        // the 14 previous entries can contain `inner.start`.
        containers.clear();
        for outer in decoded[..index].iter().rev() {
            if inner.start - outer.start >= MAX_X86_INSTRUCTION_LEN as u64 {
                break;
            }
            if outer.end > inner.start {
                containers.push(outer);
            }
        }
        if containers.is_empty() {
            continue;
        }
        if report.conflicts.len() >= limits.max_conflicts {
            report.conflict_scan_stopped_at = Some(inner.start);
            report.diagnose(ConflictDiagnostic::ConflictBudget {
                limit: limits.max_conflicts,
            });
            return;
        }
        let decodings_truncated = containers.len() > keep;
        if decodings_truncated {
            report.diagnose(ConflictDiagnostic::DecodingsPerByte { limit: keep + 1 });
            // `containers` is nearest first; keep the nearest.
            containers.truncate(keep);
        }
        let mut decodings: Vec<u64> = containers.iter().map(|d| d.start).collect();
        decodings.push(inner.start);
        decodings.sort_unstable();
        let end = containers
            .iter()
            .map(|d| d.end)
            .chain([inner.end])
            .max()
            .unwrap_or(inner.end);
        let (reached_from, reached_from_truncated) =
            reached_from(edges, &decodings, limits.max_reached_from);
        if reached_from_truncated {
            report.diagnose(ConflictDiagnostic::ReachedFromBudget {
                limit: limits.max_reached_from,
            });
        }
        report.conflicts.push(DecodingConflict {
            range: ConflictRange {
                start: decodings[0],
                end,
            },
            decodings,
            reached_from,
            decodings_truncated,
            reached_from_truncated,
        });
    }
}

/// The lowest `limit` predecessors of `decodings`. Each source list is sorted,
/// so taking `limit + 1` from each bounds the work and still finds them.
fn reached_from(edges: &Edges, decodings: &[u64], limit: usize) -> (Vec<u64>, bool) {
    let take = limit.saturating_add(1);
    let mut sources = BTreeSet::new();
    for &decoding in decodings {
        sources.extend(edges.branches(decoding).iter().take(take));
        sources.extend(edges.falls(decoding).iter().take(take));
    }
    let truncated = sources.len() > limit;
    (sources.into_iter().take(limit).collect(), truncated)
}

fn find_transfers(
    decoded: &[Decoded<'_>],
    edges: &Edges,
    stack: StackWidth,
    limits: ConflictLimits,
    factory: &mut InstructionInfoFactory,
    report: &mut ConflictReport,
) {
    let mut transfers = Vec::new();
    for index in 0..decoded.len() {
        let candidate = match decoded[index].insn.mnemonic() {
            Mnemonic::Call => call_pop(decoded, edges, stack, index),
            Mnemonic::Ret => stack_transfer(decoded, edges, stack, factory, index),
            _ => None,
        };
        let Some(transfer) = candidate else {
            continue;
        };
        if transfers.len() >= limits.max_transfers {
            report.transfer_scan_stopped_at = Some(transfer.source_va);
            report.diagnose(ConflictDiagnostic::TransferBudget {
                limit: limits.max_transfers,
            });
            break;
        }
        transfers.push(transfer);
    }
    transfers.sort_by(|a, b| {
        (a.source_va, a.target_va, a.kind).cmp(&(b.source_va, b.target_va, b.kind))
    });
    report.computed_transfers = transfers;
}

fn evidence(
    entry: &Decoded<'_>,
    role: EvidenceRole,
    register: Option<Register>,
    value: Option<u64>,
) -> TransferEvidence {
    TransferEvidence {
        address: entry.start,
        bytes: entry.source.bytes.clone(),
        role,
        register: register.map(register_name),
        value,
    }
}

fn register_name(register: Register) -> String {
    format!("{register:?}").to_ascii_lowercase()
}

fn call_pop(
    decoded: &[Decoded<'_>],
    edges: &Edges,
    stack: StackWidth,
    index: usize,
) -> Option<ComputedTransfer> {
    let call = &decoded[index];
    let direct = match stack.bitness {
        64 => Code::Call_rel32_64,
        _ => Code::Call_rel32_32,
    };
    if call.insn.code() != direct {
        return None;
    }
    let target = call.insn.near_branch_target();
    let pop = &decoded[find_index(decoded, target)?];
    if pop.insn.mnemonic() != Mnemonic::Pop
        || pop.insn.op_count() != 1
        || pop.insn.op_kind(0) != OpKind::Register
    {
        return None;
    }
    let register = pop.insn.op_register(0);
    if register.size() as u64 != stack.bytes
        || register.full_register() == Register::RSP
        || i64::from(pop.insn.stack_pointer_increment()) != stack.bytes as i64
    {
        return None;
    }
    // The popped value is the return address only if this call is the sole
    // way in. `call $+5` both branches and falls through to the `pop`.
    if edges.branches(target) != [call.start] {
        return None;
    }
    let falls = edges.falls(target);
    if !(falls.is_empty() || falls == [call.start]) {
        return None;
    }
    let pushed = call.end & stack.mask;
    Some(ComputedTransfer {
        source_va: call.start,
        target_va: target,
        kind: ComputedTransferKind::CallPop,
        evidence: vec![
            evidence(call, EvidenceRole::Call, None, Some(pushed)),
            evidence(pop, EvidenceRole::Pop, Some(register), Some(pushed)),
        ],
    })
}

/// Registers, stack, and memory effects of one decoded instruction.
struct Effects {
    writes_rsp: bool,
    writes_memory: bool,
    /// Full-register indices written (any width, conditionally or not).
    written: [bool; 16],
}

fn effects(factory: &mut InstructionInfoFactory, insn: &IcedInsn) -> Effects {
    let info = factory.info(insn);
    let mut out = Effects {
        writes_rsp: false,
        writes_memory: info
            .used_memory()
            .iter()
            .any(|memory| is_write(memory.access())),
        written: [false; 16],
    };
    for used in info.used_registers() {
        if !is_write(used.access()) {
            continue;
        }
        let full = used.register().full_register();
        if full == Register::RSP {
            out.writes_rsp = true;
        }
        if let Some(slot) = gpr_index(full) {
            out.written[slot] = true;
        }
    }
    out
}

fn is_write(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn gpr_index(full: Register) -> Option<usize> {
    Some(match full {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => return None,
    })
}

/// `(register slot, value)` for a write this module proves: `mov r, imm`,
/// `lea r, [rip+d]` or `lea r, [disp]`, and `xor/sub r, r`. Only full-width
/// destinations and 32-bit ones (which zero-extend in 64-bit mode) qualify.
fn constant_definition(insn: &IcedInsn) -> Option<(usize, u64)> {
    if insn.op_count() < 2 || insn.op_kind(0) != OpKind::Register {
        return None;
    }
    let destination = insn.op_register(0);
    let mask = match destination.size() {
        8 => u64::MAX,
        4 => 0xFFFF_FFFF,
        _ => return None,
    };
    let slot = gpr_index(destination.full_register())?;
    let value = match insn.mnemonic() {
        Mnemonic::Mov => match insn.op_kind(1) {
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => insn.immediate(1),
            _ => return None,
        },
        Mnemonic::Lea => {
            if insn.op_kind(1) != OpKind::Memory || insn.memory_index() != Register::None {
                return None;
            }
            match insn.memory_base() {
                Register::RIP | Register::EIP => insn.ip_rel_memory_address(),
                Register::None => insn.memory_displacement64(),
                _ => return None,
            }
        }
        Mnemonic::Xor | Mnemonic::Sub => {
            if insn.op_kind(1) != OpKind::Register || insn.op_register(1) != destination {
                return None;
            }
            0
        }
        _ => return None,
    };
    Some((slot, value & mask))
}

/// Instructions whose only RSP effect is `stack_pointer_increment`.
fn is_pure_stack_op(insn: &IcedInsn) -> bool {
    let pops_rsp = insn.mnemonic() == Mnemonic::Pop
        && insn.op_count() == 1
        && insn.op_kind(0) == OpKind::Register
        && insn.op_register(0).full_register() == Register::RSP;
    !pops_rsp
        && matches!(
            insn.mnemonic(),
            Mnemonic::Push
                | Mnemonic::Pop
                | Mnemonic::Pushf
                | Mnemonic::Pushfd
                | Mnemonic::Pushfq
                | Mnemonic::Popf
                | Mnemonic::Popfd
                | Mnemonic::Popfq
        )
}

/// The stack pointer at the mode's width: RSP in 64-bit code, ESP in 32-bit.
fn is_stack_pointer(register: Register, stack: StackWidth) -> bool {
    register.full_register() == Register::RSP && register.size() as u64 == stack.bytes
}

/// `value` read as a signed stack-width quantity.
fn stack_signed(value: u64, stack: StackWidth) -> i64 {
    match stack.bytes {
        8 => value as i64,
        _ => i64::from(value as u32 as i32),
    }
}

/// The RSP change of an instruction that writes RSP, when it is known:
/// pushes and pops, `add`/`sub rsp, imm`, and `lea rsp, [rsp+d]`. Any other
/// RSP write (including a narrower one such as `add esp, 8` in 64-bit code,
/// which zero-extends) gives `None`.
fn known_rsp_delta(insn: &IcedInsn, stack: StackWidth) -> Option<i64> {
    if is_pure_stack_op(insn) {
        return Some(i64::from(insn.stack_pointer_increment()));
    }
    if insn.op_count() != 2
        || insn.op_kind(0) != OpKind::Register
        || !is_stack_pointer(insn.op_register(0), stack)
    {
        return None;
    }
    match insn.mnemonic() {
        Mnemonic::Add | Mnemonic::Sub => {
            let immediate = match insn.op_kind(1) {
                OpKind::Immediate8to64
                | OpKind::Immediate32to64
                | OpKind::Immediate8to32
                | OpKind::Immediate32 => insn.immediate(1),
                _ => return None,
            };
            let value = stack_signed(immediate, stack);
            if insn.mnemonic() == Mnemonic::Add {
                Some(value)
            } else {
                value.checked_neg()
            }
        }
        Mnemonic::Lea => {
            let plain = insn.op_kind(1) == OpKind::Memory
                && insn.memory_index() == Register::None
                && is_stack_pointer(insn.memory_base(), stack);
            plain.then(|| stack_signed(insn.memory_displacement64(), stack))
        }
        _ => None,
    }
}

/// `mov [rsp], X` storing a stack-width value into the return slot: base
/// RSP (ESP in 32-bit code), no index, no displacement, default segment.
fn is_return_slot_write(insn: &IcedInsn, stack: StackWidth) -> bool {
    insn.mnemonic() == Mnemonic::Mov
        && insn.op_count() == 2
        && insn.op_kind(0) == OpKind::Memory
        && insn.memory_size().size() as u64 == stack.bytes
        && is_stack_pointer(insn.memory_base(), stack)
        && insn.memory_index() == Register::None
        && insn.memory_displacement64() == 0
        && insn.memory_segment() == Register::SS
}

/// How the transfer target reaches the slot `ret` pops.
#[derive(Clone, Copy)]
struct SlotStore {
    kind: ComputedTransferKind,
    role: EvidenceRole,
    /// The operand holding the stored value.
    operand: u32,
    /// The store's own RSP change.
    delta: i64,
}

fn slot_store(insn: &IcedInsn, stack: StackWidth) -> Option<SlotStore> {
    let width = stack.bytes as i64;
    if insn.mnemonic() == Mnemonic::Push
        && insn.op_count() == 1
        && i64::from(insn.stack_pointer_increment()) == -width
    {
        return Some(SlotStore {
            kind: ComputedTransferKind::PushRet,
            role: EvidenceRole::Push,
            operand: 0,
            delta: -width,
        });
    }
    is_return_slot_write(insn, stack).then_some(SlotStore {
        kind: ComputedTransferKind::ReturnSlotOverwrite,
        role: EvidenceRole::ReturnSlotWrite,
        operand: 1,
        delta: 0,
    })
}

/// `push X; ret` and `mov [rsp], X; ret` with `X` a proved constant.
fn stack_transfer(
    decoded: &[Decoded<'_>],
    edges: &Edges,
    stack: StackWidth,
    factory: &mut InstructionInfoFactory,
    ret_index: usize,
) -> Option<ComputedTransfer> {
    let ret = &decoded[ret_index];
    let near_ret = match stack.bitness {
        64 => matches!(ret.insn.code(), Code::Retnq | Code::Retnq_imm16),
        _ => matches!(ret.insn.code(), Code::Retnd | Code::Retnd_imm16),
    };
    if !near_ret {
        return None;
    }

    // Straight-line window ending at the `ret`: every instruction after the
    // first is entered only by fall-through from its predecessor, and every
    // instruction before the `ret` is a plain `FlowControl::Next`.
    let mut window = vec![ret_index];
    let mut current = ret_index;
    while window.len() < MAX_TRANSFER_WINDOW {
        let start = decoded[current].start;
        if !edges.branches(start).is_empty() {
            break;
        }
        let &[predecessor] = edges.falls(start) else {
            break;
        };
        let Some(previous) = find_index(decoded, predecessor) else {
            break;
        };
        if decoded[previous].insn.flow_control() != FlowControl::Next {
            break;
        }
        window.push(previous);
        current = previous;
    }
    window.reverse();
    let body: Vec<(&Decoded<'_>, Effects)> = window[..window.len() - 1]
        .iter()
        .map(|&index| (&decoded[index], effects(factory, &decoded[index].insn)))
        .collect();

    // The store is the last body instruction that touches RSP or memory;
    // nothing between it and the `ret` may move RSP or overwrite the slot.
    let store_pos = body.iter().rposition(|(entry, effect)| {
        effect.writes_rsp || effect.writes_memory || entry.insn.stack_pointer_increment() != 0
    })?;
    let store_entry = body[store_pos].0;
    let store = slot_store(&store_entry.insn, stack)?;

    // Balanced: after the `ret` pops the target, nothing the window pushed is
    // left, so the `ret` is a plain jump and not a call in disguise (`push
    // ret_addr; push target; ret`). Known RSP deltas add up; any other RSP
    // write restarts the count (see the module documentation).
    let mut pending: i64 = 0;
    for (entry, effect) in &body[..store_pos] {
        let delta = if effect.writes_rsp {
            known_rsp_delta(&entry.insn, stack)
        } else {
            Some(i64::from(entry.insn.stack_pointer_increment()))
        };
        pending = match delta {
            Some(delta) => pending.saturating_add(delta),
            None => 0,
        };
    }
    let after_ret = pending
        .saturating_add(store.delta)
        .saturating_add(stack.bytes as i64);
    if after_ret < 0 {
        return None;
    }

    let mut constants: [Option<(u64, usize)>; 16] = [None; 16];
    for (pos, (entry, effect)) in body[..store_pos].iter().enumerate() {
        for (slot, written) in effect.written.iter().enumerate() {
            if *written {
                constants[slot] = None;
            }
        }
        if let Some((slot, value)) = constant_definition(&entry.insn) {
            constants[slot] = Some((value, pos));
        }
    }

    let insn = &store_entry.insn;
    let mut evidence_list = Vec::with_capacity(3);
    let mut stored_register = None;
    let target = match insn.op_kind(store.operand) {
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => insn.immediate(store.operand) & stack.mask,
        OpKind::Register => {
            let register = insn.op_register(store.operand);
            if register.size() as u64 != stack.bytes {
                return None;
            }
            let slot = gpr_index(register.full_register())?;
            if slot == 4 {
                return None;
            }
            let (value, def_pos) = constants[slot]?;
            let value = value & stack.mask;
            evidence_list.push(evidence(
                body[def_pos].0,
                EvidenceRole::ConstantDefinition,
                Some(register),
                Some(value),
            ));
            stored_register = Some(register);
            value
        }
        _ => return None,
    };
    evidence_list.push(evidence(
        store_entry,
        store.role,
        stored_register,
        Some(target),
    ));
    evidence_list.push(evidence(ret, EvidenceRole::Ret, None, Some(target)));
    Some(ComputedTransfer {
        source_va: ret.start,
        target_va: target,
        kind: store.kind,
        evidence: evidence_list,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::{DisassemblyLimits, disassemble_linear, disassemble_recursive_bounded};

    fn recursive(code: &[u8], base: u64, entries: &[u64], bits: u32) -> Vec<Instruction> {
        let result =
            disassemble_recursive_bounded(code, base, entries, bits, DisassemblyLimits::default());
        assert!(result.diagnostics.complete, "{:?}", result.diagnostics);
        result.instructions
    }

    /// One decoding starting at every byte offset (where one exists).
    fn every_offset(code: &[u8], base: u64, bits: u32) -> Vec<Instruction> {
        (0..code.len())
            .filter_map(|offset| {
                let end = (offset + MAX_X86_INSTRUCTION_LEN).min(code.len());
                let address = base + offset as u64;
                disassemble_linear(&code[offset..end], address, bits)
                    .into_iter()
                    .next()
                    .filter(|insn| insn.address == address)
            })
            .collect()
    }

    fn synthetic(address: u64, size: u32, bytes: &[u8]) -> Instruction {
        Instruction {
            address,
            size,
            mnemonic: "junk".to_owned(),
            op_str: String::new(),
            bytes: bytes.to_vec(),
            target: None,
            is_call: false,
            is_direct_near_call: false,
            is_direct_near_jump: false,
            data_target: None,
            is_ret: false,
            is_jmp: false,
            is_cond_jmp: false,
        }
    }

    fn limits(bitness: u32) -> ConflictLimits {
        ConflictLimits {
            bitness,
            ..ConflictLimits::default()
        }
    }

    fn push_ret_targets(code: &[u8], base: u64, entries: &[u64], bits: u32) -> Vec<(u64, u64)> {
        find_conflicts(&recursive(code, base, entries, bits), limits(bits))
            .computed_transfers
            .iter()
            .filter(|t| t.kind == ComputedTransferKind::PushRet)
            .map(|t| (t.source_va, t.target_va))
            .collect()
    }

    /// Every computed transfer of a straight-line fixture entered at `base`.
    fn transfers(code: &[u8], base: u64, bits: u32) -> Vec<(ComputedTransferKind, u64, u64)> {
        find_conflicts(&recursive(code, base, &[base], bits), limits(bits))
            .computed_transfers
            .iter()
            .map(|t| (t.kind, t.source_va, t.target_va))
            .collect()
    }

    #[test]
    fn eb_ff_c0_gives_two_decodings_and_reached_from() {
        // `jmp $+1` lands on its own second byte: `FF C0` is `inc eax`.
        let insns = recursive(&[0xEB, 0xFF, 0xC0], 0x1000, &[0x1000], 64);
        assert_eq!(insns.len(), 2, "{insns:?}");
        let report = find_conflicts(&insns, ConflictLimits::default());
        assert_eq!(
            report.conflicts,
            vec![DecodingConflict {
                range: ConflictRange {
                    start: 0x1000,
                    end: 0x1003
                },
                decodings: vec![0x1000, 0x1001],
                reached_from: vec![0x1000],
                decodings_truncated: false,
                reached_from_truncated: false,
            }]
        );
        assert!(report.diagnostics.is_empty(), "{report:?}");
        assert!(report.computed_transfers.is_empty());
    }

    #[test]
    fn junk_byte_after_jcc_is_detected() {
        // xor eax,eax; jz L; db E8; L: mov eax,1; ret
        let junk = [
            0x31, 0xC0, 0x74, 0x01, 0xE8, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
        ];
        let report = find_conflicts(&recursive(&junk, 0, &[0], 64), limits(64));
        let first = report.conflicts.first().expect("conflict at L");
        assert_eq!(first.decodings, vec![4, 5]);
        // The jcc reaches the junk call by fall-through and L by its branch.
        assert_eq!(first.reached_from, vec![2]);
        assert_eq!(first.range, ConflictRange { start: 4, end: 10 });
        // The junk call (4..9) runs into `add bl,al` at 9, which overlaps
        // `mov eax,1` (5..10) and the `ret` at 10. 9 is reached only by the
        // junk call's fall-through, 10 only by the mov's.
        let shape: Vec<_> = report
            .conflicts
            .iter()
            .map(|c| (c.range, c.decodings.clone(), c.reached_from.clone()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (ConflictRange { start: 4, end: 10 }, vec![4, 5], vec![2]),
                (ConflictRange { start: 5, end: 11 }, vec![5, 9], vec![2, 4]),
                (ConflictRange { start: 9, end: 11 }, vec![9, 10], vec![4, 5]),
            ]
        );

        // Same code without the junk byte: no conflicts at all.
        let clean = [0x31, 0xC0, 0x74, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
        let report = find_conflicts(&recursive(&clean, 0, &[0], 64), limits(64));
        assert!(report.conflicts.is_empty(), "{report:?}");
    }

    #[test]
    fn call_pop_is_reported_only_when_the_call_is_the_sole_way_in() {
        // call $+5; pop rax; ret
        let code = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3];
        let report = find_conflicts(&recursive(&code, 0x1000, &[0x1000], 64), limits(64));
        assert_eq!(report.computed_transfers.len(), 1, "{report:?}");
        let transfer = &report.computed_transfers[0];
        assert_eq!(transfer.kind, ComputedTransferKind::CallPop);
        assert_eq!((transfer.source_va, transfer.target_va), (0x1000, 0x1005));
        let pop = &transfer.evidence[1];
        assert_eq!(pop.role, EvidenceRole::Pop);
        assert_eq!(pop.register.as_deref(), Some("rax"));
        assert_eq!(pop.value, Some(0x1005));

        // 32-bit get-PC thunk.
        let report = find_conflicts(&recursive(&code, 0x40_1000, &[0x40_1000], 32), limits(32));
        let transfer = &report.computed_transfers[0];
        assert_eq!(transfer.evidence[1].register.as_deref(), Some("eax"));
        assert_eq!(transfer.evidence[1].value, Some(0x40_1005));

        // A second branch into the pop (jmp at 7 back to 5): not proved.
        let shared = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3, 0xEB, 0xFC];
        let report = find_conflicts(&recursive(&shared, 0, &[0, 7], 64), limits(64));
        assert!(
            !report
                .computed_transfers
                .iter()
                .any(|t| t.kind == ComputedTransferKind::CallPop),
            "{report:?}"
        );

        // call L; db E8 (junk); L: pop rax; ret. Execution continues at L,
        // rax receives the junk byte's address, and the junk overlaps L.
        let skip = [
            0xE8, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x58, 0xC3, 0x00, 0x00, 0x00,
        ];
        let report = find_conflicts(&recursive(&skip, 0, &[0], 64), limits(64));
        let transfer = report
            .computed_transfers
            .iter()
            .find(|t| t.kind == ComputedTransferKind::CallPop)
            .expect("call/pop over junk");
        assert_eq!((transfer.source_va, transfer.target_va), (0, 6));
        assert_eq!(transfer.evidence[1].value, Some(5));
        assert!(report.conflicts.iter().any(|c| c.decodings.contains(&6)));
    }

    #[test]
    fn push_ret_targets_are_proved_constants() {
        // push 0x11223344; ret
        let imm = [0x68, 0x44, 0x33, 0x22, 0x11, 0xC3];
        assert_eq!(push_ret_targets(&imm, 0, &[0], 64), vec![(5, 0x1122_3344)]);
        // push imm32 sign-extends to 64 bits, and not in 32-bit mode.
        let negative = [0x68, 0x00, 0x00, 0x00, 0x80, 0xC3];
        assert_eq!(
            push_ret_targets(&negative, 0, &[0], 64),
            vec![(5, 0xFFFF_FFFF_8000_0000)]
        );
        assert_eq!(
            push_ret_targets(&negative, 0x40_1000, &[0x40_1000], 32),
            vec![(0x40_1005, 0x8000_0000)]
        );

        // lea rax,[rip+0x10]; push rax; ret
        let base = 0x1_4000_1000;
        let lea = [0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, 0x50, 0xC3];
        let report = find_conflicts(&recursive(&lea, base, &[base], 64), limits(64));
        assert_eq!(report.computed_transfers.len(), 1, "{report:?}");
        let transfer = &report.computed_transfers[0];
        assert_eq!(transfer.kind, ComputedTransferKind::PushRet);
        assert_eq!(
            (transfer.source_va, transfer.target_va),
            (base + 8, base + 0x17)
        );
        let roles: Vec<_> = transfer.evidence.iter().map(|e| e.role).collect();
        assert_eq!(
            roles,
            [
                EvidenceRole::ConstantDefinition,
                EvidenceRole::Push,
                EvidenceRole::Ret
            ]
        );
        assert_eq!(transfer.evidence[0].address, base);

        // mov eax,0x12345678 zero-extends rax; push rax; ret
        let mov = [0xB8, 0x78, 0x56, 0x34, 0x12, 0x50, 0xC3];
        assert_eq!(push_ret_targets(&mov, 0, &[0], 64), vec![(6, 0x1234_5678)]);
    }

    #[test]
    fn push_ret_without_a_proved_constant_is_not_reported() {
        // push rax; ret (rax unknown)
        assert!(push_ret_targets(&[0x50, 0xC3], 0, &[0], 64).is_empty());
        // mov eax,imm; mov eax,[rcx]; push rax; ret
        let clobbered = [0xB8, 0x78, 0x56, 0x34, 0x12, 0x8B, 0x01, 0x50, 0xC3];
        assert!(push_ret_targets(&clobbered, 0, &[0], 64).is_empty());
        // mov eax,imm; mov al,5; push rax; ret (partial write)
        let partial = [0xB8, 0x78, 0x56, 0x34, 0x12, 0xB0, 0x05, 0x50, 0xC3];
        assert!(push_ret_targets(&partial, 0, &[0], 64).is_empty());
        // push 1; mov [rsp],rax; ret (the slot is overwritten)
        let overwrite = [0x68, 0x01, 0x00, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0xC3];
        assert!(transfers(&overwrite, 0, 64).is_empty());
        // jmp 7 (to the ret); push 1; ret: the ret has a second way in.
        let entered = [0xEB, 0x05, 0x68, 0x01, 0x00, 0x00, 0x00, 0xC3];
        assert!(push_ret_targets(&entered, 0, &[0, 2], 64).is_empty());
        assert_eq!(push_ret_targets(&entered, 0, &[2], 64), vec![(7, 1)]);
    }

    #[test]
    fn balanced_and_unbalanced_push_ret_are_distinguished() {
        // push 1; push 2; ret leaves 1 pushed: a call in disguise, not a jump.
        let push_push_ret = [
            0x68, 0x01, 0x00, 0x00, 0x00, 0x68, 0x02, 0x00, 0x00, 0x00, 0xC3,
        ];
        assert!(push_ret_targets(&push_push_ret, 0, &[0], 64).is_empty());
        // push 1; add rsp,8; ret returns to whatever was below.
        let add_rsp = [0x68, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x08, 0xC3];
        assert!(push_ret_targets(&add_rsp, 0, &[0], 64).is_empty());
        // push 1; pop rcx; push 2; ret is balanced.
        let balanced = [
            0x68, 0x01, 0x00, 0x00, 0x00, 0x59, 0x68, 0x02, 0x00, 0x00, 0x00, 0xC3,
        ];
        assert_eq!(push_ret_targets(&balanced, 0, &[0], 64), vec![(11, 2)]);
        // push 1; mov rsp,rbp (a new stack of unknown depth restarts the
        // count); push 2; ret.
        let reset = [
            0x68, 0x01, 0x00, 0x00, 0x00, 0x48, 0x89, 0xEC, 0x68, 0x02, 0x00, 0x00, 0x00, 0xC3,
        ];
        assert_eq!(push_ret_targets(&reset, 0, &[0], 64), vec![(13, 2)]);
    }

    #[test]
    fn known_rsp_deltas_count_toward_the_push_ret_balance() {
        // `push 1; <rsp op>; push 2; ret` in 64-bit code. The window is
        // balanced exactly when the rsp op pops the 8 bytes `push 1` left.
        let around = |middle: &[u8]| {
            let mut code = vec![0x68, 0x01, 0x00, 0x00, 0x00];
            code.extend_from_slice(middle);
            code.extend_from_slice(&[0x68, 0x02, 0x00, 0x00, 0x00, 0xC3]);
            let ret = code.len() as u64 - 1;
            (push_ret_targets(&code, 0, &[0], 64), ret)
        };
        let cases: [(&str, &[u8], bool); 9] = [
            (
                "sub rsp,8 leaves 16 bytes",
                &[0x48, 0x83, 0xEC, 0x08],
                false,
            ),
            ("add rsp,0 leaves 8 bytes", &[0x48, 0x83, 0xC4, 0x00], false),
            (
                "lea rsp,[rsp] leaves 8 bytes",
                &[0x48, 0x8D, 0x24, 0x24],
                false,
            ),
            (
                "lea rsp,[rsp-8] leaves 16",
                &[0x48, 0x8D, 0x64, 0x24, 0xF8],
                false,
            ),
            (
                "sub rsp,0x100 leaves 0x108",
                &[0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00],
                false,
            ),
            ("add rsp,8 pops it", &[0x48, 0x83, 0xC4, 0x08], true),
            (
                "lea rsp,[rsp+8] pops it",
                &[0x48, 0x8D, 0x64, 0x24, 0x08],
                true,
            ),
            ("sub rsp,-8 pops it", &[0x48, 0x83, 0xEC, 0xF8], true),
            (
                "add rsp,0x10 pops more",
                &[0x48, 0x81, 0xC4, 0x10, 0x00, 0x00, 0x00],
                true,
            ),
        ];
        for (name, middle, balanced) in cases {
            let (targets, ret) = around(middle);
            let expected = if balanced { vec![(ret, 2)] } else { Vec::new() };
            assert_eq!(targets, expected, "{name}");
        }
        // `sub rsp,8; add rsp,8` cancel out; the leftover `push 1` remains.
        let (targets, _) = around(&[0x48, 0x83, 0xEC, 0x08, 0x48, 0x83, 0xC4, 0x08]);
        assert!(targets.is_empty());
        // `add esp,8` in 64-bit code zero-extends: an unknown write, which
        // restarts the count, so the two earlier pushes are forgotten (read
        // as a known +8 they would leave 8 bytes and reject the transfer).
        let (targets, ret) = around(&[0x68, 0x01, 0x00, 0x00, 0x00, 0x83, 0xC4, 0x08]);
        assert_eq!(targets, vec![(ret, 2)]);

        // 32-bit: push 1; add esp,4; push 2; ret is balanced, and with
        // sub esp,4 it is not.
        let code32 = |middle: [u8; 3]| {
            let mut code = vec![0x6A, 0x01];
            code.extend_from_slice(&middle);
            code.extend_from_slice(&[0x6A, 0x02, 0xC3]);
            push_ret_targets(&code, 0x40_1000, &[0x40_1000], 32)
        };
        assert_eq!(code32([0x83, 0xC4, 0x04]), vec![(0x40_1007, 2)]);
        assert!(code32([0x83, 0xEC, 0x04]).is_empty());
    }

    #[test]
    fn return_slot_overwrites_with_a_proved_constant_are_transfers() {
        use ComputedTransferKind::ReturnSlotOverwrite as Overwrite;
        // mov qword [rsp],0x401000; ret
        let imm = [0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0xC3];
        let report = find_conflicts(&recursive(&imm, 0, &[0], 64), limits(64));
        assert_eq!(report.computed_transfers.len(), 1, "{report:?}");
        let transfer = &report.computed_transfers[0];
        assert_eq!(
            (transfer.kind, transfer.source_va, transfer.target_va),
            (Overwrite, 8, 0x40_1000)
        );
        let roles: Vec<_> = transfer.evidence.iter().map(|e| e.role).collect();
        assert_eq!(roles, [EvidenceRole::ReturnSlotWrite, EvidenceRole::Ret]);
        assert_eq!(transfer.evidence[0].address, 0);
        assert_eq!(transfer.evidence[0].value, Some(0x40_1000));
        let json = serde_json::to_value(transfer).unwrap();
        assert_eq!(json["kind"], "return_slot_overwrite");
        assert_eq!(json["evidence"][0]["role"], "return_slot_write");

        // The imm32 sign-extends to 64 bits.
        let negative = [0x48, 0xC7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x80, 0xC3];
        assert_eq!(
            transfers(&negative, 0, 64),
            vec![(Overwrite, 8, 0xFFFF_FFFF_8000_0000)]
        );

        // lea rax,[rip+0x10]; mov [rsp],rax; ret: the register is proved.
        let base = 0x1_4000_1000;
        let lea = [
            0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0xC3,
        ];
        let report = find_conflicts(&recursive(&lea, base, &[base], 64), limits(64));
        let [transfer] = report.computed_transfers.as_slice() else {
            panic!("{report:?}");
        };
        assert_eq!(
            (transfer.kind, transfer.source_va, transfer.target_va),
            (Overwrite, base + 11, base + 0x17)
        );
        let roles: Vec<_> = transfer.evidence.iter().map(|e| e.role).collect();
        assert_eq!(
            roles,
            [
                EvidenceRole::ConstantDefinition,
                EvidenceRole::ReturnSlotWrite,
                EvidenceRole::Ret
            ]
        );
        assert_eq!(transfer.evidence[1].register.as_deref(), Some("rax"));

        // push 1; mov qword [rsp],2; ret overwrites the pushed slot: a jump.
        let pushed = [
            0x68, 0x01, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x04, 0x24, 0x02, 0x00, 0x00, 0x00, 0xC3,
        ];
        assert_eq!(transfers(&pushed, 0, 64), vec![(Overwrite, 13, 2)]);
        // A nop between the store and the ret changes nothing.
        let nop = [0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0x90, 0xC3];
        assert_eq!(transfers(&nop, 0, 64), vec![(Overwrite, 9, 0x40_1000)]);

        // 32-bit: mov dword [esp],0x401000; ret.
        let esp = [0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0xC3];
        assert_eq!(
            transfers(&esp, 0x40_2000, 32),
            vec![(Overwrite, 0x40_2007, 0x40_1000)]
        );
    }

    #[test]
    fn return_slot_writes_that_are_not_proved_or_not_the_slot_are_not_transfers() {
        let rejected: [(&str, &[u8]); 9] = [
            // The stored register is unknown.
            ("mov [rsp],rax", &[0x48, 0x89, 0x04, 0x24, 0xC3]),
            // A dword store in 64-bit code leaves the high half.
            (
                "mov dword [rsp],imm",
                &[0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0xC3],
            ),
            // Not the return slot.
            (
                "mov qword [rsp+8],imm",
                &[0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x10, 0x40, 0x00, 0xC3],
            ),
            (
                "mov qword [rbp],imm",
                &[0x48, 0xC7, 0x45, 0x00, 0x00, 0x10, 0x40, 0x00, 0xC3],
            ),
            (
                "mov qword fs:[rsp],imm",
                &[0x64, 0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0xC3],
            ),
            // The stack moves after the store.
            (
                "mov qword [rsp],imm; add rsp,0",
                &[
                    0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0x48, 0x83, 0xC4, 0x00, 0xC3,
                ],
            ),
            // Another memory write after the store.
            (
                "mov qword [rsp],imm; mov [rcx],eax",
                &[
                    0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0x89, 0x01, 0xC3,
                ],
            ),
            // push 1; push 2; mov [rsp],3; ret leaves 1 pushed: a call in
            // disguise.
            (
                "push; push; mov [rsp],imm",
                &[
                    0x68, 0x01, 0x00, 0x00, 0x00, 0x68, 0x02, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x04,
                    0x24, 0x03, 0x00, 0x00, 0x00, 0xC3,
                ],
            ),
            // sub rsp,16; mov [rsp],imm; ret leaves 8 of the reserved bytes.
            (
                "sub rsp,16; mov [rsp],imm",
                &[
                    0x48, 0x83, 0xEC, 0x10, 0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0xC3,
                ],
            ),
        ];
        for (name, code) in rejected {
            assert!(transfers(code, 0, 64).is_empty(), "{name}");
        }
        // The control for the last case: with sub rsp,8 the overwritten slot
        // is exactly the reserved one, so the `ret` leaves nothing behind.
        let control = [
            0x48, 0x83, 0xEC, 0x08, 0x48, 0xC7, 0x04, 0x24, 0x00, 0x10, 0x40, 0x00, 0xC3,
        ];
        assert_eq!(
            transfers(&control, 0, 64),
            vec![(ComputedTransferKind::ReturnSlotOverwrite, 12, 0x40_1000)]
        );
    }

    #[test]
    fn conflict_budget_on_4k_linear_sweep_is_reported() {
        let pattern = [0xEB, 0xFF, 0xC0];
        let code: Vec<u8> = (0..4096).map(|i| pattern[i % pattern.len()]).collect();
        let insns = every_offset(&code, 0, 64);
        assert!(insns.len() > 4000, "{}", insns.len());

        let report = find_conflicts(&insns, ConflictLimits::default());
        assert_eq!(report.conflicts.len(), DEFAULT_MAX_CONFLICTS);
        assert!(
            report
                .diagnostics
                .contains(&ConflictDiagnostic::ConflictBudget {
                    limit: DEFAULT_MAX_CONFLICTS
                })
        );
        // The scan stopped at the next conflicting decoding, well inside the buffer.
        let last = *report.conflicts.last().unwrap().decodings.last().unwrap();
        let stopped = report.conflict_scan_stopped_at.expect("stop recorded");
        assert!(stopped > last && stopped < 4096, "{last} {stopped}");

        // Without the budget the same sweep has many more conflicts, and the
        // budgeted report is exactly their prefix.
        let full = find_conflicts(
            &insns,
            ConflictLimits {
                max_conflicts: usize::MAX,
                ..ConflictLimits::default()
            },
        );
        assert!(full.conflicts.len() > 3000, "{}", full.conflicts.len());
        assert_eq!(
            report.conflicts[..],
            full.conflicts[..DEFAULT_MAX_CONFLICTS]
        );
        assert_eq!(full.conflict_scan_stopped_at, None);
        assert_eq!(
            *full.conflicts[DEFAULT_MAX_CONFLICTS]
                .decodings
                .last()
                .unwrap(),
            stopped
        );
    }

    #[test]
    fn decodings_per_byte_are_capped_at_four() {
        // Ten operand-size prefixes before nop: the decoding at every offset
        // runs to byte 10, so eleven decodings cover byte 10.
        let mut code = vec![0x66; 10];
        code.push(0x90);
        let insns = every_offset(&code, 0, 64);
        assert_eq!(insns.len(), 11);
        let report = find_conflicts(&insns, ConflictLimits::default());
        let last = report.conflicts.last().unwrap();
        assert_eq!(last.decodings, vec![7, 8, 9, 10]);
        assert!(last.decodings_truncated);
        assert_eq!(last.range, ConflictRange { start: 7, end: 11 });
        assert!(
            report
                .diagnostics
                .contains(&ConflictDiagnostic::DecodingsPerByte {
                    limit: DEFAULT_MAX_DECODINGS_PER_BYTE
                })
        );
        // The first conflict (decodings 0 and 1) is within the cap.
        assert_eq!(report.conflicts[0].decodings, vec![0, 1]);
        assert!(!report.conflicts[0].decodings_truncated);
    }

    #[test]
    fn input_order_and_duplicates_do_not_change_the_report() {
        let code = [
            0xEB, 0xFF, 0xC0, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x68, 0x11, 0x22, 0x33, 0x44,
            0xC3,
        ];
        let insns = every_offset(&code, 0, 64);
        let report = find_conflicts(&insns, limits(64));
        assert!(!report.conflicts.is_empty() && !report.computed_transfers.is_empty());

        let mut shuffled: Vec<Instruction> = insns.iter().rev().cloned().collect();
        shuffled.extend(insns.iter().cloned());
        let again = find_conflicts(&shuffled, limits(64));
        assert_eq!(again.conflicts, report.conflicts);
        assert_eq!(again.computed_transfers, report.computed_transfers);
        assert_eq!(again.duplicate_addresses, insns.len());

        let json = serde_json::to_string(&report).unwrap();
        let back: ConflictReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
    }

    #[test]
    fn malformed_entries_are_ignored_and_bad_bitness_is_diagnosed() {
        let entries = [
            synthetic(u64::MAX - 1, 3, &[0x48, 0x31, 0xC0]), // end overflows
            synthetic(0x10, 2, &[0x90]),                     // size mismatch
            synthetic(0x20, 0, &[]),                         // empty
            synthetic(0x30, 16, &[0x66; 16]),                // too long
            synthetic(0x40, 2, &[0x90, 0x90]),               // decodes to 1 byte
            synthetic(0x50, 1, &[0x0F]),                     // invalid
            synthetic(0x60, 1, &[0xC3]),                     // valid ret
        ];
        let report = find_conflicts(&entries, ConflictLimits::default());
        assert_eq!(report.instructions_examined, 7);
        assert_eq!(report.instructions_ignored, 6);
        assert!(report.conflicts.is_empty() && report.computed_transfers.is_empty());

        let report = find_conflicts(&entries, limits(16));
        assert_eq!(
            report.diagnostics,
            vec![ConflictDiagnostic::UnsupportedBitness { bitness: 16 }]
        );
        assert_eq!(report.instructions_examined, 0);

        let report = find_conflicts(
            &entries,
            ConflictLimits {
                max_instructions: 2,
                ..ConflictLimits::default()
            },
        );
        assert_eq!(report.instructions_examined, 2);
        assert_eq!(
            report.diagnostics,
            vec![ConflictDiagnostic::InstructionBudget { limit: 2 }]
        );
    }

    #[test]
    fn seeded_mutations_stay_bounded_and_match_a_pairwise_oracle() {
        let seed = [
            0xEB, 0xFF, 0xC0, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x68, 0x11, 0x22, 0x33, 0x44,
            0xC3, 0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0x50, 0xC3, 0x74, 0x01, 0xE8,
        ];
        let generous = ConflictLimits {
            max_decodings_per_byte: MAX_X86_INSTRUCTION_LEN + 1,
            max_reached_from: usize::MAX,
            ..ConflictLimits::default()
        };
        let tight = ConflictLimits {
            max_conflicts: 3,
            max_decodings_per_byte: 2,
            max_reached_from: 1,
            max_transfers: 1,
            ..ConflictLimits::default()
        };
        let mut conflicts_seen = 0usize;
        for (case, bytes) in
            crate::test_mutations::byte_mutations(&seed, 2048, 0x5EED_5EED).enumerate()
        {
            let mut insns = every_offset(&bytes, 0x1000, 64);
            let report = find_conflicts(&insns, generous);
            conflicts_seen += report.conflicts.len();

            // Oracle: every overlapping pair of the (valid, unique) input is
            // reported once, keyed by its later start, and nothing else is.
            let mut expected = BTreeSet::new();
            for a in &insns {
                for b in &insns {
                    if a.address < b.address && b.address < a.end() {
                        expected.insert((a.address, b.address));
                    }
                }
            }
            let mut actual = BTreeSet::new();
            for conflict in &report.conflicts {
                let (&inner, outers) = conflict.decodings.split_last().unwrap();
                assert!(!outers.is_empty(), "case {case}");
                for &outer in outers {
                    assert!(actual.insert((outer, inner)), "case {case} duplicate");
                }
                assert_eq!(conflict.range.start, conflict.decodings[0], "case {case}");
                assert!(conflict.range.end > inner, "case {case}");
                // Soundness of reached_from against the input's own fields.
                for source in &conflict.reached_from {
                    let source = insns.iter().find(|i| i.address == *source).unwrap();
                    assert!(
                        conflict.decodings.iter().any(|&d| {
                            source.target == Some(d) || (source.end() == d && !source.is_jmp)
                        }),
                        "case {case}"
                    );
                }
            }
            assert_eq!(actual, expected, "case {case}");

            // Hostile additions and tight limits: bounded, no panic.
            insns.push(synthetic(u64::MAX, 1, &[0xC3]));
            insns.push(synthetic(0x1000, 15, &bytes[..bytes.len().min(15)]));
            insns.extend(recursive_any(&bytes));
            let report = find_conflicts(&insns, tight);
            assert!(report.conflicts.len() <= tight.max_conflicts);
            assert!(report.computed_transfers.len() <= tight.max_transfers);
            for conflict in &report.conflicts {
                assert_eq!(conflict.decodings.len(), 2, "case {case}");
                assert!(conflict.reached_from.len() <= 1, "case {case}");
            }
            assert!(report.diagnostics.len() <= 6);
        }
        assert!(conflicts_seen > 2048, "{conflicts_seen}");
    }

    fn recursive_any(code: &[u8]) -> Vec<Instruction> {
        disassemble_recursive_bounded(code, 0x1000, &[0x1000], 64, DisassemblyLimits::default())
            .instructions
    }
}
