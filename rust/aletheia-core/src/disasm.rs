//! x86/x64 disassembler. Port of `aletheia/disasm.py`.
//!
//! Backed by the pure-Rust `iced-x86` decoder (no C toolchain required).
//! Ships linear-sweep disassembly + a small recursive-descent walker that
//! follows direct call/jmp targets to build a basic function-level view.
//!
//! Intel syntax is used by both this decoder and the Python Capstone backend;
//! formatting may differ. Unit tests pin instruction/control-flow semantics.
//! The PE/detector parity gate does not assert byte-identical disassembly text.

use crate::cancellation::{Cancellation, Cancelled};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction as IcedInsn, IntelFormatter,
    OpKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub mod conflicts;

/// A single decoded instruction. Mirrors `Instruction` on the Python side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    pub size: u32,
    pub mnemonic: String,
    pub op_str: String,
    #[serde(with = "hex_bytes")]
    pub bytes: Vec<u8>,
    /// Absolute destination for a DIRECT branch (call / jmp / jcc with an
    /// immediate operand). `None` for indirect and non-branches.
    pub target: Option<u64>,
    pub is_call: bool,
    #[serde(default)]
    pub is_direct_near_call: bool,
    #[serde(default)]
    pub is_direct_near_jump: bool,
    /// Image address of a statically addressed memory operand, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_target: Option<u64>,
    pub is_ret: bool,
    /// Unconditional jump: no fallthrough.
    pub is_jmp: bool,
    /// Conditional branch (jcc): has both a taken target and a fallthrough.
    pub is_cond_jmp: bool,
}

impl Instruction {
    /// Address one past the last byte of this instruction.
    /// Saturates for malformed, externally deserialized instructions.
    pub fn end(&self) -> u64 {
        self.address.saturating_add(self.size as u64)
    }
    /// Checked exclusive end for consumers that must distinguish overflow.
    pub fn checked_end(&self) -> Option<u64> {
        self.address.checked_add(self.size as u64)
    }
    /// Convenience: any branch (call or jump, conditional or not).
    pub fn is_branch(&self) -> bool {
        self.is_call || self.is_jmp || self.is_cond_jmp
    }
}

// serde helper: hex-encode bytes for compact JSON transit.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        let hex: String = b.iter().map(|x| format!("{:02x}", x)).collect();
        s.serialize_str(&hex)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        if !s.len().is_multiple_of(2) {
            return Err(serde::de::Error::custom(
                "instruction bytes have an odd hex length",
            ));
        }
        fn nibble(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        }
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let high = nibble(pair[0]);
                let low = nibble(pair[1]);
                match (high, low) {
                    (Some(high), Some(low)) => Ok((high << 4) | low),
                    _ => Err(serde::de::Error::custom(
                        "instruction bytes contain invalid hex",
                    )),
                }
            })
            .collect()
    }
}

/// Resource ceilings enforced while decoding, rather than after allocation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DisassemblyLimits {
    pub max_instructions: usize,
    pub max_decode_attempts: usize,
    /// Candidate entries / branch targets examined, including duplicates and
    /// external targets. Also bounds the total number of queued addresses.
    pub max_work_items: usize,
    /// Disable to keep per-function decompilation out of direct callees.
    pub follow_calls: bool,
}

impl Default for DisassemblyLimits {
    fn default() -> Self {
        Self {
            max_instructions: 100_000,
            max_decode_attempts: 200_000,
            max_work_items: 50_000,
            follow_calls: true,
        }
    }
}

impl DisassemblyLimits {
    /// Compatibility mode for the historical, unbounded Vec-returning APIs.
    pub fn unlimited() -> Self {
        Self {
            max_instructions: usize::MAX,
            max_decode_attempts: usize::MAX,
            max_work_items: usize::MAX,
            follow_calls: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisassemblyStopReason {
    InstructionLimit,
    DecodeLimit,
    WorkLimit,
    UnsupportedBitness,
    AddressOverflow,
    InvalidRegion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisassemblyDiagnostics {
    /// True means traversal exhausted its work without a resource/configuration
    /// stop. Invalid instructions still end their recursive path and are counted.
    pub complete: bool,
    pub stop_reason: Option<DisassemblyStopReason>,
    pub decode_attempts: usize,
    pub work_items: usize,
    pub invalid_instructions: usize,
    pub out_of_range_targets: usize,
}

impl Default for DisassemblyDiagnostics {
    fn default() -> Self {
        Self {
            complete: true,
            stop_reason: None,
            decode_attempts: 0,
            work_items: 0,
            invalid_instructions: 0,
            out_of_range_targets: 0,
        }
    }
}

impl DisassemblyDiagnostics {
    fn stop(&mut self, reason: DisassemblyStopReason) {
        self.complete = false;
        self.stop_reason = Some(reason);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DisassemblyResult {
    pub instructions: Vec<Instruction>,
    /// In-range supplied seeds and direct-call targets, not ordinary jump labels.
    pub function_entries: Vec<u64>,
    pub diagnostics: DisassemblyDiagnostics,
}

/// One executable mapping. Regions may be supplied unsorted but must not
/// overlap; no allocation is made for holes between their virtual addresses.
#[derive(Debug, Clone, Copy)]
pub struct CodeRegion<'a> {
    pub base: u64,
    pub bytes: &'a [u8],
}

/// Disassemble a byte slice as if mapped at `base`. Linear sweep — decodes
/// straight through and advances one byte on an undecodable input (the
/// classic linear-sweep recovery), so a data gap does not truncate everything
/// after it.
pub fn disassemble_linear(code: &[u8], base: u64, bits: u32) -> Vec<Instruction> {
    disassemble_linear_bounded(code, base, bits, DisassemblyLimits::unlimited()).instructions
}

pub fn disassemble_linear_bounded(
    code: &[u8],
    base: u64,
    bits: u32,
    limits: DisassemblyLimits,
) -> DisassemblyResult {
    let mut result = DisassemblyResult::default();
    if !matches!(bits, 32 | 64) {
        result
            .diagnostics
            .stop(DisassemblyStopReason::UnsupportedBitness);
        return result;
    }
    let Some(region_end) = base.checked_add(code.len() as u64) else {
        result
            .diagnostics
            .stop(DisassemblyStopReason::AddressOverflow);
        return result;
    };
    let mut decoder = Decoder::with_ip(bits, code, base, DecoderOptions::NONE);
    let mut fmt = IntelFormatter::new();
    let mut insn = IcedInsn::default();
    let mut entries = BTreeSet::new();
    if !code.is_empty() {
        entries.insert(base);
    }
    while decoder.can_decode() {
        if result.instructions.len() >= limits.max_instructions {
            result
                .diagnostics
                .stop(DisassemblyStopReason::InstructionLimit);
            break;
        }
        if result.diagnostics.decode_attempts >= limits.max_decode_attempts {
            result.diagnostics.stop(DisassemblyStopReason::DecodeLimit);
            break;
        }
        let start = decoder.ip();
        result.diagnostics.decode_attempts += 1;
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            result.diagnostics.invalid_instructions += 1;
            // Invalid instructions can consume multiple bytes. Recovery must
            // advance from the *original* start, not the decoder's consumed IP.
            let next_off = (start - base) as usize + 1;
            if next_off >= code.len() {
                break;
            }
            decoder = Decoder::with_ip(
                bits,
                &code[next_off..],
                base + next_off as u64,
                DecoderOptions::NONE,
            );
            continue;
        }
        let converted = convert(&insn, code, base, &mut fmt);
        if converted.is_call
            && let Some(target) = converted.target
        {
            if (base..region_end).contains(&target) {
                entries.insert(target);
            } else {
                result.diagnostics.out_of_range_targets += 1;
            }
        }
        result.instructions.push(converted);
    }
    result.function_entries = entries.into_iter().collect();
    result
}

/// Recursive-descent disassembly from one or more entry points. Follows
/// direct calls + jumps; stops at rets / indirect terminators. Deduplicates
/// on address. Ordered by address in the returned vec.
pub fn disassemble_recursive(
    code: &[u8],
    base: u64,
    entries: &[u64],
    bits: u32,
) -> Vec<Instruction> {
    disassemble_recursive_bounded(code, base, entries, bits, DisassemblyLimits::unlimited())
        .instructions
}

pub fn disassemble_recursive_bounded(
    code: &[u8],
    base: u64,
    entries: &[u64],
    bits: u32,
    limits: DisassemblyLimits,
) -> DisassemblyResult {
    disassemble_regions_bounded(&[CodeRegion { base, bytes: code }], entries, bits, limits)
}

pub fn disassemble_regions_bounded(
    regions: &[CodeRegion<'_>],
    entries: &[u64],
    bits: u32,
    limits: DisassemblyLimits,
) -> DisassemblyResult {
    disassemble_regions_cancellable(regions, entries, bits, limits, Cancellation::NEVER)
        .expect("cancellation is disabled")
}

pub(crate) fn disassemble_regions_cancellable(
    regions: &[CodeRegion<'_>],
    entries: &[u64],
    bits: u32,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
) -> Result<DisassemblyResult, Cancelled> {
    walk_regions(
        regions,
        entries,
        InstructionSet::X86(bits),
        limits,
        cancel,
        None,
    )
}

pub(crate) fn disassemble_arm64_regions(
    regions: &[CodeRegion<'_>],
    entries: &[u64],
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
) -> Result<DisassemblyResult, Cancelled> {
    walk_regions(
        regions,
        entries,
        InstructionSet::Arm64,
        limits,
        cancel,
        None,
    )
}

/// Continue the same traversal with recovered block starts. Its limits and
/// diagnostic counters continue to apply, and block starts do not become functions.
pub(crate) fn extend_regions_cancellable(
    regions: &[CodeRegion<'_>],
    block_starts: &[u64],
    bits: u32,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
    previous: DisassemblyResult,
) -> Result<DisassemblyResult, Cancelled> {
    walk_regions(
        regions,
        block_starts,
        InstructionSet::X86(bits),
        limits,
        cancel,
        Some(previous),
    )
}

#[derive(Clone, Copy)]
enum InstructionSet {
    X86(u32),
    Arm64,
}

// One cursor lives on the stack for each path. Keep the x86 decoder in place
// so choosing another ISA does not allocate for every x86 traversal seed.
#[allow(clippy::large_enum_variant)]
enum RegionDecoder<'a> {
    X86(Decoder<'a>),
    Arm64 { address: u64, remaining: &'a [u8] },
}

impl<'a> RegionDecoder<'a> {
    fn new(isa: InstructionSet, address: u64, remaining: &'a [u8]) -> Self {
        match isa {
            InstructionSet::X86(bits) => Self::X86(Decoder::with_ip(
                bits,
                remaining,
                address,
                DecoderOptions::NONE,
            )),
            InstructionSet::Arm64 => Self::Arm64 { address, remaining },
        }
    }

    fn can_decode(&self) -> bool {
        match self {
            Self::X86(decoder) => decoder.can_decode(),
            Self::Arm64 { remaining, .. } => !remaining.is_empty(),
        }
    }

    fn ip(&self) -> u64 {
        match self {
            Self::X86(decoder) => decoder.ip(),
            Self::Arm64 { address, .. } => *address,
        }
    }

    fn decode(&mut self, region: &CodeRegion<'_>, fmt: &mut IntelFormatter) -> Option<Instruction> {
        match self {
            Self::X86(decoder) => {
                let insn = decoder.decode();
                (!insn.is_invalid()).then(|| convert(&insn, region.bytes, region.base, fmt))
            }
            Self::Arm64 { address, remaining } => {
                let (word, tail) = remaining.split_first_chunk::<4>()?;
                let instruction = crate::arm64::instruction(*address, *word)?;
                *address = address.checked_add(4)?;
                *remaining = tail;
                Some(instruction)
            }
        }
    }
}

fn walk_regions(
    regions: &[CodeRegion<'_>],
    entries: &[u64],
    isa: InstructionSet,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
    previous: Option<DisassemblyResult>,
) -> Result<DisassemblyResult, Cancelled> {
    cancel.check()?;
    let new_function_seeds = previous.is_none();
    let mut result = previous.unwrap_or_default();
    if matches!(isa, InstructionSet::X86(bits) if !matches!(bits, 32 | 64)) {
        result
            .diagnostics
            .stop(DisassemblyStopReason::UnsupportedBitness);
        return Ok(result);
    }
    let mut regions: Vec<_> = regions
        .iter()
        .filter(|r| !r.bytes.is_empty())
        .copied()
        .collect();
    regions.sort_by_key(|r| r.base);
    let mut previous_end = None;
    for region in &regions {
        let Some(end) = region.base.checked_add(region.bytes.len() as u64) else {
            result
                .diagnostics
                .stop(DisassemblyStopReason::AddressOverflow);
            return Ok(result);
        };
        if previous_end.is_some_and(|previous| previous > region.base) {
            result
                .diagnostics
                .stop(DisassemblyStopReason::InvalidRegion);
            return Ok(result);
        }
        previous_end = Some(end);
    }
    let mut work = VecDeque::new();
    let mut queued = BTreeSet::new();
    let mut functions: BTreeSet<_> = std::mem::take(&mut result.function_entries)
        .into_iter()
        .collect();
    let mut seen: BTreeMap<_, _> = std::mem::take(&mut result.instructions)
        .into_iter()
        .map(|instruction| (instruction.address, instruction))
        .collect();
    let mut fmt = IntelFormatter::new();
    for &entry in entries {
        if !schedule(
            entry,
            &regions,
            &mut work,
            &mut queued,
            limits,
            &mut result.diagnostics,
        ) {
            break;
        }
        if new_function_seeds && region_at(&regions, entry).is_some() {
            functions.insert(entry);
        }
    }
    'work: while let Some(addr) = work.pop_front() {
        if seen.contains_key(&addr) {
            continue;
        }
        let Some(region) = region_at(&regions, addr) else {
            continue;
        };
        let start = (addr - region.base) as usize;
        let mut decoder = RegionDecoder::new(isa, addr, &region.bytes[start..]);
        while decoder.can_decode() {
            if result.diagnostics.decode_attempts & 255 == 0 {
                cancel.check()?;
            }
            if seen.contains_key(&decoder.ip()) {
                break;
            }
            if seen.len() >= limits.max_instructions {
                result
                    .diagnostics
                    .stop(DisassemblyStopReason::InstructionLimit);
                break 'work;
            }
            if result.diagnostics.decode_attempts >= limits.max_decode_attempts {
                result.diagnostics.stop(DisassemblyStopReason::DecodeLimit);
                break 'work;
            }
            result.diagnostics.decode_attempts += 1;
            let Some(converted) = decoder.decode(region, &mut fmt) else {
                result.diagnostics.invalid_instructions += 1;
                break;
            };
            let ip = converted.address;
            let target = converted.target;
            let is_call = converted.is_call;
            let is_ret = converted.is_ret;
            let is_uncond = converted.is_jmp;
            let next = converted.end();
            seen.insert(ip, converted);
            if let Some(target) = target {
                if is_call && region_at(&regions, target).is_some() {
                    functions.insert(target);
                }
                if is_call && !limits.follow_calls && region_at(&regions, target).is_none() {
                    result.diagnostics.out_of_range_targets += 1;
                }
                if (!is_call || limits.follow_calls)
                    && !schedule(
                        target,
                        &regions,
                        &mut work,
                        &mut queued,
                        limits,
                        &mut result.diagnostics,
                    )
                {
                    break 'work;
                }
            }
            if is_ret || is_uncond {
                break;
            }
            // Fallthrough may enter an adjacent executable section, but it
            // never traverses unmapped gaps or allocates bytes for those gaps.
            if !decoder.can_decode()
                && region_at(&regions, next).is_some()
                && !schedule(
                    next,
                    &regions,
                    &mut work,
                    &mut queued,
                    limits,
                    &mut result.diagnostics,
                )
            {
                break 'work;
            }
        }
    }
    result.instructions = seen.into_values().collect();
    result.function_entries = functions.into_iter().collect();
    Ok(result)
}

fn region_at<'r, 'a>(regions: &'r [CodeRegion<'a>], addr: u64) -> Option<&'r CodeRegion<'a>> {
    let index = regions.partition_point(|r| r.base <= addr).checked_sub(1)?;
    let region = &regions[index];
    (addr - region.base < region.bytes.len() as u64).then_some(region)
}

fn schedule(
    addr: u64,
    regions: &[CodeRegion<'_>],
    work: &mut VecDeque<u64>,
    queued: &mut BTreeSet<u64>,
    limits: DisassemblyLimits,
    diagnostics: &mut DisassemblyDiagnostics,
) -> bool {
    if diagnostics.work_items >= limits.max_work_items {
        diagnostics.stop(DisassemblyStopReason::WorkLimit);
        return false;
    }
    diagnostics.work_items += 1;
    if region_at(regions, addr).is_none() {
        diagnostics.out_of_range_targets += 1;
    } else if queued.insert(addr) {
        work.push_back(addr);
    }
    true
}

/// A basic block: a maximal straight-line run of instructions ending in a
/// branch, return, or the address just before another block starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,               // exclusive
    pub instructions: Vec<u64>, // addresses of insns in this block, in order
    pub succs: Vec<u64>,        // successor block starts
}

/// Build a CFG (list of basic blocks) from a set of decoded instructions.
/// Blocks start at branch targets, post-branch instructions, and discontinuous
/// runs. Successors refer only to decoded blocks; returns and indirect jumps
/// never acquire accidental fallthrough edges.
pub fn build_cfg(insns: &[Instruction]) -> Vec<BasicBlock> {
    build_cfg_with_leaders(insns, std::iter::empty())
}

pub(crate) fn build_cfg_with_leaders(
    insns: &[Instruction],
    additional: impl IntoIterator<Item = u64>,
) -> Vec<BasicBlock> {
    let by_addr: BTreeMap<u64, &Instruction> = insns
        .iter()
        .filter(|i| i.size > 0 && i.checked_end().is_some())
        .map(|i| (i.address, i))
        .collect();
    let Some((&first, _)) = by_addr.first_key_value() else {
        return Vec::new();
    };
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(first);
    leaders.extend(
        additional
            .into_iter()
            .filter(|address| by_addr.contains_key(address)),
    );
    let mut previous_end = None;
    for i in by_addr.values() {
        if previous_end.is_some_and(|end| end != i.address) {
            leaders.insert(i.address);
        }
        previous_end = Some(i.end());
        if let Some(t) = i.target
            && by_addr.contains_key(&t)
        {
            leaders.insert(t);
        }
        if i.is_branch() || i.is_ret {
            let ft = i.end();
            if by_addr.contains_key(&ft) {
                leaders.insert(ft);
            }
        }
    }
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let leaders_v: Vec<u64> = leaders.iter().copied().collect();
    for (idx, &leader) in leaders_v.iter().enumerate() {
        let next_leader = leaders_v.get(idx + 1).copied().unwrap_or(u64::MAX);
        let mut instructions = Vec::new();
        let mut cur = leader;
        let mut end = leader;
        let mut succs = Vec::new();
        let mut allows_fallthrough = true;
        while cur < next_leader {
            let Some(&i) = by_addr.get(&cur) else {
                break;
            };
            instructions.push(cur);
            end = i.end();
            if i.is_ret {
                allows_fallthrough = false;
                break;
            }
            if i.is_jmp {
                allows_fallthrough = false;
                if let Some(t) = i.target
                    && by_addr.contains_key(&t)
                {
                    succs.push(t);
                }
                break;
            }
            if i.is_cond_jmp {
                if let Some(t) = i.target
                    && by_addr.contains_key(&t)
                {
                    succs.push(t);
                }
                if by_addr.contains_key(&i.end()) {
                    succs.push(i.end());
                }
                break;
            }
            cur = i.end();
        }
        // A block that fell through into the next leader has that leader as
        // its sole successor (unless a branch already populated succs).
        if allows_fallthrough
            && succs.is_empty()
            && by_addr.contains_key(&next_leader)
            && end == next_leader
        {
            succs.push(next_leader);
        }
        succs.sort_unstable();
        succs.dedup();
        blocks.push(BasicBlock {
            start: leader,
            end,
            instructions,
            succs,
        });
    }
    blocks
}

/// Cross-references: for each address, the set of addresses that CALL or
/// unconditionally JMP to it. Direct branches only.
pub fn compute_xrefs(insns: &[Instruction]) -> std::collections::BTreeMap<u64, Vec<u64>> {
    let mut out: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    for i in insns {
        if let Some(t) = i.target
            && (i.is_call || i.is_jmp)
        {
            out.entry(t).or_default().push(i.address);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn convert(insn: &IcedInsn, code: &[u8], base: u64, fmt: &mut IntelFormatter) -> Instruction {
    // iced-x86 IntelFormatter's format_operands is private; format() produces
    // "mnemonic op1, op2, ..." which we split at the first whitespace.
    let mut full = String::new();
    fmt.format(insn, &mut full);
    let (mnemonic, op_str) = match full.split_once(char::is_whitespace) {
        Some((m, o)) => (m.to_string(), o.trim_start().to_string()),
        None => (full.clone(), String::new()),
    };
    let bytes = insn
        .ip()
        .checked_sub(base)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|start| start.checked_add(insn.len()).map(|end| (start, end)))
        .and_then(|(start, end)| code.get(start..end))
        .unwrap_or(&[])
        .to_vec();

    let fc = insn.flow_control();
    let is_call = matches!(fc, FlowControl::Call | FlowControl::IndirectCall);
    let is_ret = matches!(fc, FlowControl::Return);
    let is_uncond_jmp = matches!(
        fc,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
    );
    let is_cond_jmp = matches!(fc, FlowControl::ConditionalBranch);
    let is_direct_near_jump = (is_uncond_jmp || is_cond_jmp)
        && matches!(
            insn.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
    let data_target = if insn.mnemonic() != iced_x86::Mnemonic::Nop
        && insn.op_kinds().any(|kind| kind == OpKind::Memory)
        && !matches!(
            insn.segment_prefix(),
            iced_x86::Register::FS | iced_x86::Register::GS
        ) {
        if insn.is_ip_rel_memory_operand() {
            Some(insn.ip_rel_memory_address())
        } else if insn.memory_base() == iced_x86::Register::None
            && insn.memory_index() == iced_x86::Register::None
        {
            Some(insn.memory_displacement64())
        } else {
            None
        }
    } else {
        None
    };

    // Direct-branch target: first operand is an immediate branch target.
    let target = if (is_call || is_uncond_jmp || is_cond_jmp) && insn.op_count() > 0 {
        match insn.op0_kind() {
            OpKind::NearBranch64 => Some(insn.near_branch64()),
            OpKind::NearBranch32 => Some(insn.near_branch32() as u64),
            OpKind::NearBranch16 => Some(insn.near_branch16() as u64),
            OpKind::FarBranch32 => Some(insn.far_branch32() as u64),
            OpKind::FarBranch16 => Some(insn.far_branch16() as u64),
            _ => None,
        }
    } else {
        None
    };

    Instruction {
        address: insn.ip(),
        size: insn.len() as u32,
        mnemonic,
        op_str,
        bytes,
        target,
        is_call,
        is_direct_near_call: insn.is_call_near(),
        is_direct_near_jump,
        data_target,
        is_ret,
        is_jmp: is_uncond_jmp,
        is_cond_jmp,
    }
}

pub(crate) fn direct_near_call_target(code: &[u8], bitness: u32, address: u64) -> Option<u64> {
    let instruction = Decoder::with_ip(bitness, code, address, DecoderOptions::NONE).decode();
    instruction
        .is_call_near()
        .then(|| instruction.near_branch_target())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_disasm_mov_ret() {
        // 48 89 c3      mov rbx, rax
        // c3            ret
        let code = &[0x48, 0x89, 0xC3, 0xC3];
        let insns = disassemble_linear(code, 0x1000, 64);
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "mov");
        assert_eq!(insns[0].address, 0x1000);
        assert_eq!(insns[0].size, 3);
        assert_eq!(insns[1].mnemonic, "ret");
        assert!(insns[1].is_ret);
    }

    #[test]
    fn absolute_data_operands_exclude_tls_and_memory_nops() {
        let code = [
            0x8b, 0x05, 0x78, 0x56, 0x34, 0x12, // mov eax, [0x12345678]
            0x64, 0xa1, 0x78, 0x56, 0x34, 0x12, // mov eax, fs:[0x12345678]
            0x0f, 0x1f, 0x05, 0x78, 0x56, 0x34, 0x12, // nop [0x12345678]
        ];
        let instructions = disassemble_linear(&code, 0x1000, 32);
        assert_eq!(
            instructions
                .iter()
                .map(|instruction| instruction.data_target)
                .collect::<Vec<_>>(),
            [Some(0x1234_5678), None, None],
        );
    }

    #[test]
    fn direct_call_has_target() {
        // e8 05 00 00 00      call +5   (target: 0x100A)
        let code = &[
            0xE8, 0x05, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3,
        ];
        let insns = disassemble_linear(code, 0x1000, 64);
        assert!(insns[0].is_call);
        assert_eq!(insns[0].target, Some(0x100A));
    }

    #[test]
    fn direct_jcc_marked_conditional_with_target() {
        // 74 05          je +5   (target: 0x1007)
        let code = &[0x74, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3];
        let insns = disassemble_linear(code, 0x1000, 64);
        assert!(insns[0].is_cond_jmp);
        assert_eq!(insns[0].target, Some(0x1007));
    }

    #[test]
    fn unconditional_jmp_marked() {
        // eb 02          jmp +2  (target: 0x1004)
        let code = &[0xEB, 0x02, 0x90, 0x90, 0xC3];
        let insns = disassemble_linear(code, 0x1000, 64);
        assert!(insns[0].is_jmp);
        assert!(!insns[0].is_cond_jmp);
        assert_eq!(insns[0].target, Some(0x1004));
    }

    #[test]
    fn recursive_follows_call() {
        // e8 05 00 00 00 (call to 0x100A)
        // c3             (ret at 0x1005)
        // (data 0x1006 .. 0x1009)
        // 48 31 c0 c3    (xor rax,rax; ret at 0x100A)
        let mut code = vec![
            0xE8, 0x05, 0x00, 0x00, 0x00, 0xC3, 0, 0, 0, 0, 0x48, 0x31, 0xC0, 0xC3,
        ];
        let insns = disassemble_recursive(&code, 0x1000, &[0x1000], 64);
        let addrs: Vec<u64> = insns.iter().map(|i| i.address).collect();
        assert!(addrs.contains(&0x1000), "should decode call");
        assert!(addrs.contains(&0x100A), "should follow call target");
        // We should NOT decode the data gap at 0x1006..0x100A.
        assert!(!addrs.contains(&0x1006));
        let _ = &mut code; // keep mut warning quiet
    }

    #[test]
    fn cfg_two_blocks_from_jcc() {
        // 0x1000: je +2   -> block ends here, succs = 0x1004 (target), 0x1002 (fallthrough)
        // 0x1002: nop
        // 0x1003: c3 ret  (or just terminator)
        // 0x1004: nop
        // 0x1005: c3 ret
        let code = &[0x74, 0x02, 0x90, 0xC3, 0x90, 0xC3];
        let insns = disassemble_linear(code, 0x1000, 64);
        let cfg = build_cfg(&insns);
        assert!(
            cfg.len() >= 2,
            "expected at least 2 blocks, got {}",
            cfg.len()
        );
        let entry = &cfg[0];
        assert_eq!(entry.start, 0x1000);
        assert!(entry.succs.contains(&0x1004), "jcc target should be a succ");
        assert!(
            entry.succs.contains(&0x1002),
            "fallthrough should be a succ"
        );
    }

    #[test]
    fn xrefs_records_call_targets() {
        // 0x1000: call 0x100A
        // 0x1005: nop nop nop nop nop
        // 0x100A: ret
        let code = &[0xE8, 0x05, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3];
        let insns = disassemble_linear(code, 0x1000, 64);
        let x = compute_xrefs(&insns);
        assert_eq!(x.get(&0x100A), Some(&vec![0x1000]));
    }

    #[test]
    fn linear_invalid_recovery_advances_from_instruction_start() {
        // LOCK NOP is invalid and consumes both bytes in iced-x86. The NOP
        // itself remains a valid resynchronization point one byte later.
        let result = disassemble_linear_bounded(
            &[0xF0, 0x90, 0xC3],
            0x1000,
            64,
            DisassemblyLimits::default(),
        );
        let addresses: Vec<_> = result.instructions.iter().map(|i| i.address).collect();
        assert_eq!(addresses, vec![0x1001, 0x1002]);
        assert_eq!(result.diagnostics.invalid_instructions, 1);
        assert_eq!(result.diagnostics.decode_attempts, 3);
        assert!(result.diagnostics.complete);
    }

    #[test]
    fn linear_instruction_budget_stops_before_extra_decode() {
        let result = disassemble_linear_bounded(
            &[0x90; 8],
            0x1000,
            64,
            DisassemblyLimits {
                max_instructions: 2,
                ..Default::default()
            },
        );
        assert_eq!(result.instructions.len(), 2);
        assert_eq!(result.diagnostics.decode_attempts, 2);
        assert_eq!(
            result.diagnostics.stop_reason,
            Some(DisassemblyStopReason::InstructionLimit)
        );
        assert!(!result.diagnostics.complete);
    }

    #[test]
    fn invalid_linear_inputs_are_charged_to_decode_budget() {
        let result = disassemble_linear_bounded(
            &[0xF0, 0x90, 0xC3],
            0x1000,
            64,
            DisassemblyLimits {
                max_decode_attempts: 1,
                ..Default::default()
            },
        );
        assert!(result.instructions.is_empty());
        assert_eq!(result.diagnostics.decode_attempts, 1);
        assert_eq!(result.diagnostics.invalid_instructions, 1);
        assert_eq!(
            result.diagnostics.stop_reason,
            Some(DisassemblyStopReason::DecodeLimit)
        );
    }

    #[test]
    fn exact_budget_can_complete_at_end_of_input() {
        let result = disassemble_linear_bounded(
            &[0x90, 0xC3],
            0x1000,
            64,
            DisassemblyLimits {
                max_instructions: 2,
                max_decode_attempts: 2,
                ..Default::default()
            },
        );
        assert!(result.diagnostics.complete);
        assert_eq!(result.instructions.len(), 2);
    }

    #[test]
    fn recursive_instruction_and_decode_budgets_are_enforced() {
        for limits in [
            DisassemblyLimits {
                max_instructions: 2,
                ..Default::default()
            },
            DisassemblyLimits {
                max_decode_attempts: 2,
                ..Default::default()
            },
        ] {
            let result = disassemble_recursive_bounded(&[0x90; 8], 0x1000, &[0x1000], 64, limits);
            assert_eq!(result.instructions.len(), 2);
            assert_eq!(result.diagnostics.decode_attempts, 2);
            assert!(!result.diagnostics.complete);
        }
    }

    #[test]
    fn work_budget_stops_branch_enqueues_and_retains_decoded_instruction() {
        let code = [0xE8, 1, 0, 0, 0, 0xC3, 0xC3];
        let result = disassemble_recursive_bounded(
            &code,
            0x1000,
            &[0x1000],
            64,
            DisassemblyLimits {
                max_work_items: 1,
                ..Default::default()
            },
        );
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.diagnostics.work_items, 1);
        assert_eq!(
            result.diagnostics.stop_reason,
            Some(DisassemblyStopReason::WorkLimit)
        );
    }

    #[test]
    fn duplicate_seeds_cannot_create_unbounded_work() {
        let result = disassemble_recursive_bounded(
            &[0xC3],
            0x1000,
            &[0x1000, 0x1000, 0x1000],
            64,
            DisassemblyLimits {
                max_work_items: 1,
                ..Default::default()
            },
        );
        assert_eq!(result.diagnostics.work_items, 1);
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(
            result.diagnostics.stop_reason,
            Some(DisassemblyStopReason::WorkLimit)
        );
    }

    #[test]
    fn indirect_jump_terminates_recursive_path_and_cfg() {
        let code = [0xFF, 0xE0, 0x90, 0xC3]; // jmp rax; nop; ret
        let recursive = disassemble_recursive(&code, 0x1000, &[0x1000], 64);
        assert_eq!(recursive.len(), 1);
        assert!(recursive[0].is_jmp);
        assert_eq!(recursive[0].target, None);
        let cfg = build_cfg(&disassemble_linear(&code, 0x1000, 64));
        assert_eq!(cfg.len(), 2);
        assert!(cfg[0].succs.is_empty());
        assert_eq!(cfg[0].end, 0x1002);
    }

    #[test]
    fn return_does_not_fall_through_to_another_function() {
        let cfg = build_cfg(&disassemble_linear(&[0xC3, 0xC3], 0x1000, 64));
        assert_eq!(cfg.len(), 2);
        assert!(cfg[0].succs.is_empty());
        assert!(cfg[1].succs.is_empty());
    }

    #[test]
    fn cfg_includes_unsorted_discontinuous_runs_without_dangling_edges() {
        let mut instructions = disassemble_linear(&[0xC3], 0x2000, 64);
        instructions.extend(disassemble_linear(&[0x90], 0x1000, 64));
        let cfg = build_cfg(&instructions);
        assert_eq!(
            cfg.iter().map(|b| b.start).collect::<Vec<_>>(),
            vec![0x1000, 0x2000]
        );
        assert!(cfg.iter().all(|b| b.succs.is_empty()));
        let external = build_cfg(&disassemble_linear(&[0xEB, 0x7F], 0x1000, 64));
        assert!(external[0].succs.is_empty());
    }

    #[test]
    fn function_entries_are_seeds_and_calls_not_jump_labels() {
        let code = [0xE8, 3, 0, 0, 0, 0xEB, 2, 0x90, 0xC3, 0xC3];
        let result = disassemble_recursive_bounded(
            &code,
            0x1000,
            &[0x1000],
            64,
            DisassemblyLimits::default(),
        );
        assert_eq!(result.function_entries, vec![0x1000, 0x1008]);
        assert!(result.instructions.iter().any(|i| i.address == 0x1009));
    }

    #[test]
    fn per_function_mode_discovers_but_does_not_decode_callee() {
        let code = [0xE8, 1, 0, 0, 0, 0xC3, 0xC3];
        let result = disassemble_recursive_bounded(
            &code,
            0x1000,
            &[0x1000],
            64,
            DisassemblyLimits {
                follow_calls: false,
                ..Default::default()
            },
        );
        assert_eq!(result.function_entries, vec![0x1000, 0x1006]);
        assert_eq!(
            result
                .instructions
                .iter()
                .map(|i| i.address)
                .collect::<Vec<_>>(),
            vec![0x1000, 0x1005]
        );
        assert!(result.diagnostics.complete);
    }

    #[test]
    fn regions_follow_backward_calls_without_allocating_virtual_holes() {
        let mut caller = vec![0xE8];
        caller.extend((0x1000_i32 - 0x7000_0005_i32).to_le_bytes());
        caller.push(0xC3);
        let regions = [
            CodeRegion {
                base: 0x7000_0000,
                bytes: &caller,
            },
            CodeRegion {
                base: 0x1000,
                bytes: &[0xC3],
            },
        ];
        let result =
            disassemble_regions_bounded(&regions, &[0x7000_0000], 64, DisassemblyLimits::default());
        assert_eq!(
            result
                .instructions
                .iter()
                .map(|i| i.address)
                .collect::<Vec<_>>(),
            vec![0x1000, 0x7000_0000, 0x7000_0005]
        );
        assert_eq!(result.function_entries, vec![0x1000, 0x7000_0000]);
        assert_eq!(result.diagnostics.decode_attempts, 3);
        assert!(result.diagnostics.complete);
    }

    #[test]
    fn regions_follow_cross_section_jumps_and_adjacent_fallthrough_only() {
        let jump = [0xE9, 0xFB, 0x1F, 0, 0]; // 0x1000 -> 0x3000
        let regions = [
            CodeRegion {
                base: 0x1000,
                bytes: &jump,
            },
            CodeRegion {
                base: 0x3000,
                bytes: &[0x90],
            },
            CodeRegion {
                base: 0x3001,
                bytes: &[0xC3],
            },
            CodeRegion {
                base: 0x4000,
                bytes: &[0xC3],
            },
        ];
        let result =
            disassemble_regions_bounded(&regions, &[0x1000], 64, DisassemblyLimits::default());
        assert_eq!(
            result
                .instructions
                .iter()
                .map(|i| i.address)
                .collect::<Vec<_>>(),
            vec![0x1000, 0x3000, 0x3001]
        );
        assert_eq!(result.function_entries, vec![0x1000]);
        assert!(result.diagnostics.complete);
    }

    #[test]
    fn region_overlap_and_address_overflow_are_explicit_errors() {
        let overlap = [
            CodeRegion {
                base: 0x1000,
                bytes: &[0x90, 0xC3],
            },
            CodeRegion {
                base: 0x1001,
                bytes: &[0xC3],
            },
        ];
        let result =
            disassemble_regions_bounded(&overlap, &[0x1000], 64, DisassemblyLimits::default());
        assert_eq!(
            result.diagnostics.stop_reason,
            Some(DisassemblyStopReason::InvalidRegion)
        );
        for result in [
            disassemble_linear_bounded(&[0xC3], u64::MAX, 64, DisassemblyLimits::default()),
            disassemble_recursive_bounded(
                &[0xC3],
                u64::MAX,
                &[u64::MAX],
                64,
                DisassemblyLimits::default(),
            ),
        ] {
            assert!(result.instructions.is_empty());
            assert_eq!(
                result.diagnostics.stop_reason,
                Some(DisassemblyStopReason::AddressOverflow)
            );
        }
    }

    #[test]
    fn invalid_bitness_is_reported_without_decoder_panic() {
        for bits in [0, 16, 63, 128] {
            let result = disassemble_recursive_bounded(
                &[0x90],
                0x1000,
                &[0x1000],
                bits,
                DisassemblyLimits::default(),
            );
            assert!(result.instructions.is_empty());
            assert_eq!(
                result.diagnostics.stop_reason,
                Some(DisassemblyStopReason::UnsupportedBitness)
            );
        }
    }

    #[test]
    fn hex_deserialization_rejects_odd_nonhex_and_unicode_inputs() {
        let instruction = disassemble_linear(&[0x90], 0x1000, 64).remove(0);
        let mut json = serde_json::to_value(&instruction).unwrap();
        for invalid in ["0", "abc", "gg", "é", "€", "0é0", "\u{1F600}"] {
            json["bytes"] = serde_json::Value::String(invalid.to_owned());
            assert!(
                serde_json::from_value::<Instruction>(json.clone()).is_err(),
                "{invalid:?}"
            );
        }
        json["bytes"] = serde_json::Value::String("90AB".to_owned());
        assert_eq!(
            serde_json::from_value::<Instruction>(json).unwrap().bytes,
            vec![0x90, 0xAB]
        );
    }

    #[test]
    fn malformed_instruction_ranges_cannot_hang_cfg_or_overflow_end() {
        let mut instruction = disassemble_linear(&[0x90], 0x1000, 64).remove(0);
        instruction.size = 0;
        assert!(build_cfg(&[instruction.clone()]).is_empty());
        instruction.address = u64::MAX;
        instruction.size = 1;
        assert_eq!(instruction.end(), u64::MAX);
        assert_eq!(instruction.checked_end(), None);
        assert!(build_cfg(&[instruction]).is_empty());
    }
}
