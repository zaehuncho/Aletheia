//! Win64 stack and register evidence from the reachable native IR.

mod aggregate;
mod argument_bounds;
mod argument_ranges;
mod call_cursor;
pub(crate) mod captured_reads;
mod copy_loops;
mod fill_loops;
mod length_cursor;
mod nullable_receiver;
mod stack_probe;

use super::*;
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::unwind;
pub(crate) use aggregate::{ArgumentAccess, ArgumentMemoryAccess};
pub use aggregate::{
    ArgumentLayout, FieldAccess, IndexBound, IndexEvidence, IndexedAccess, IndexedArgument,
    PointerLayout, PointerLoad, Region as LayoutRegion, RegionEvidence, StackLayout,
};
use aggregate::{IndexProofs, IndexResolver, PrivateWriteBounds};
pub(crate) mod initialization;
pub(crate) mod private_address;
pub(crate) use copy_loops::{byte_copy_accesses, mapped_byte_copy_accesses};
use std::collections::{BTreeMap, VecDeque};

pub(super) const ARG_REGS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];
const XMM_LOW_32: u8 = 1;
const XMM_LOW_64: u8 = 3;
const XMM0_UNOBSERVED: u8 = 1;
const XMM0_WRITTEN_32: u8 = 2;
const XMM0_WRITTEN_64: u8 = 4;
pub(crate) const WIN64_HOME_BYTES: i64 = 32;
pub(crate) const VOLATILE_REGS: [Gpr; 7] = [
    Gpr::Rax,
    Gpr::Rcx,
    Gpr::Rdx,
    Gpr::R8,
    Gpr::R9,
    Gpr::R10,
    Gpr::R11,
];
const ENCODED_REGS: [Gpr; 16] = [
    Gpr::Rax,
    Gpr::Rcx,
    Gpr::Rdx,
    Gpr::Rbx,
    Gpr::Rsp,
    Gpr::Rbp,
    Gpr::Rsi,
    Gpr::Rdi,
    Gpr::R8,
    Gpr::R9,
    Gpr::R10,
    Gpr::R11,
    Gpr::R12,
    Gpr::R13,
    Gpr::R14,
    Gpr::R15,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    pub arguments: Vec<RegisterArgument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scalar_arguments: Vec<ScalarArgument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scalar_result: Option<ScalarWidth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_sites: Vec<super::calls::CallSite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicated_scalar_arguments: Vec<super::calls::DuplicatedScalarArgument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_functions: Vec<super::calls::CallFunction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argument_layouts: Vec<ArgumentLayout>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointer_layouts: Vec<PointerLayout>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indexed_arguments: Vec<IndexedArgument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_layouts: Vec<StackLayout>,
    pub stack_slots: Vec<StackSlot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indexed_stack_accesses: Vec<IndexedStackAccess>,
    pub unwind: UnwindReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_probe: Option<StackProbe>,
    /// Edge and instruction coverage for this pass. Arguments remain candidates.
    pub partial: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackProbe {
    pub size: u32,
    pub load: Source,
    pub call: Source,
    pub adjustment: Source,
    pub target_va: u64,
}

impl StackProbe {
    /// Use the proven compiler prologue effects in an analysis-only view.
    pub(crate) fn frame_view(self, function: &Function) -> Option<Function> {
        let [load, call, adjustment, ..] = function.instructions.as_slice() else {
            return None;
        };
        if load.source != self.load
            || call.source != self.call
            || adjustment.source != self.adjustment
        {
            return None;
        }
        let mut view = function.clone();
        view.instructions[1].operation = Operation::Nop;
        let Operation::Update { source, .. } = &mut view.instructions[2].operation else {
            return None;
        };
        *source = Value::Immediate {
            width: Width::W64,
            bits: u64::from(self.size),
        };
        Some(view)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterArgument {
    /// One-based Win64 argument position, including holes.
    pub position: u8,
    pub register: Gpr,
    pub uses: Vec<RegisterUse>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterUse {
    pub source: Source,
    pub part: RegisterPart,
    pub incoming: IncomingBits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalarArgument {
    pub position: u8,
    pub register: Xmm,
    pub width: ScalarWidth,
    pub source: Source,
    pub incoming: IncomingBits,
}

pub(crate) fn confirmed_scalar_argument(frame: &Analysis, position: u8) -> Option<&ScalarArgument> {
    if frame.partial {
        return None;
    }
    let mut uses = frame
        .scalar_arguments
        .iter()
        .filter(|argument| argument.position == position);
    let first = uses.next()?;
    (first.incoming == IncomingBits::All
        && uses.all(|argument| {
            argument.incoming == IncomingBits::All && argument.width == first.width
        }))
    .then_some(first)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncomingBits {
    /// Every bit read is the entry value along all recovered paths to this use.
    All,
    /// Some of the read bits are known to retain their entry value.
    Some,
    /// The entry value can reach this use along some recovered or unresolved paths.
    Possible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSlot {
    /// Effective address minus RSP at function entry, before any prologue.
    pub entry_offset: i64,
    /// Scalar dereference width.
    pub width: Option<Width>,
    /// Packed dereference width. Address-only observations omit both widths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_width: Option<u8>,
    pub region: StackRegion,
    pub accesses: Vec<StackAccess>,
}

impl StackSlot {
    pub(crate) fn bytes(&self) -> Option<u32> {
        self.width
            .map(|width| width.bits() / 8)
            .or(self.byte_width.map(u32::from))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StackRegion {
    Local,
    SavedRegister { register: Gpr },
    ReturnAddress,
    RegisterHome { position: u8 },
    IncomingArgument { position: u64 },
    Unclassified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackAccess {
    pub source: Source,
    pub kind: AccessKind,
}

/// A scalar indexed access or address computation inside the active private frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedStackAccess {
    pub source: Source,
    pub address: Address,
    pub width: Width,
    pub kind: AccessKind,
    /// Inclusive entry-RSP-relative lower bound.
    pub entry_start: i64,
    /// Exclusive entry-RSP-relative upper bound. For an address computation,
    /// this is the last possible byte address plus one.
    pub entry_end: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    Read,
    Write,
    ReadWrite,
    Address,
}

#[derive(Clone, Copy)]
enum AccessWidth {
    AddressOnly,
    Scalar(Width),
    Packed(u8),
}

#[derive(Clone, Copy, Default)]
pub(crate) struct StackState {
    pub rsp: Option<i64>,
    pub frame_base: Option<i64>,
    pub opaque_write: bool,
}

pub(crate) const MAX_FIXED_STACK_BYTES: i64 = 4095;

/// Decode the constant RSP change accepted by the fixed-frame proofs.
pub(crate) fn fixed_rsp_adjustment(operation: &Operation) -> Option<i64> {
    immediate_rsp_adjustment(operation)
        .filter(|delta| delta.unsigned_abs() <= MAX_FIXED_STACK_BYTES as u64)
}

pub(crate) fn immediate_rsp_adjustment(operation: &Operation) -> Option<i64> {
    let Operation::Update {
        destination: Location::Register { register },
        operator,
        source: Value::Immediate {
            width: Width::W64,
            bits,
        },
        ..
    } = *operation
    else {
        return None;
    };
    if register.parent != Gpr::Rsp
        || register.part != RegisterPart::Full64
        || bits == 0
        || bits > i64::MAX as u64
        || !bits.is_multiple_of(8)
    {
        return None;
    }
    match operator {
        Alu::Add => Some(bits as i64),
        Alu::Subtract => Some(-(bits as i64)),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UnwindReport {
    NoRecord,
    Unavailable { reason: String },
    Matched { info: unwind::Info },
    Incomplete { info: unwind::Info, reason: String },
    Conflict { info: unwind::Info, reason: String },
}

impl UnwindReport {
    pub(crate) fn stack_base_register(&self) -> Gpr {
        match self {
            Self::Matched { info } => info
                .frame
                .and_then(|frame| ENCODED_REGS.get(usize::from(frame.register)).copied())
                .unwrap_or(Gpr::Rbp),
            _ => Gpr::Rbp,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StackAlias {
    Unrelated,
    Possible,
    Exact(i64),
    Indexed(IndexedAddress),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct IndexedAddress {
    // The register value was sampled here, even if the register changes before use.
    at: u64,
    index: Gpr,
    scale: u8,
    base_offset: i64,
}

impl StackAlias {
    fn offset(self) -> Option<i64> {
        match self {
            Self::Exact(offset) => Some(offset),
            _ => None,
        }
    }

    fn shift(self, offset: impl FnOnce(i64) -> Option<i64>) -> Self {
        match self {
            Self::Exact(base) => offset(base).map_or(Self::Possible, Self::Exact),
            Self::Indexed(mut address) => match offset(address.base_offset) {
                Some(base_offset) => {
                    address.base_offset = base_offset;
                    Self::Indexed(address)
                }
                None => Self::Possible,
            },
            other => other,
        }
    }

    fn weaken(self) -> Self {
        match self {
            Self::Unrelated => Self::Unrelated,
            _ => Self::Possible,
        }
    }

    /// The alias of a value that is one of two inputs.
    fn join(self, other: Self) -> Self {
        if self == other { self } else { Self::Possible }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    stack_alias: [StackAlias; 16],
    may_incoming: [u64; 4],
    must_incoming: [u64; 4],
    xmm_may_incoming: [u8; 4],
    xmm_must_incoming: [u8; 4],
    // Entry aliases for bits 31:0 and 63:32, independently of one another.
    xmm_input: [[Option<Xmm>; 2]; Xmm::ALL.len()],
    xmm0_writes: u8,
    origins: aggregate::Origins,
}

impl State {
    fn entry() -> Self {
        let mut stack_alias = [StackAlias::Unrelated; 16];
        stack_alias[Gpr::Rsp as usize] = StackAlias::Exact(0);
        // The incoming nonvolatile RBP may hold the caller's frame base.
        // Full definitions in this function replace that provenance.
        stack_alias[Gpr::Rbp as usize] = StackAlias::Possible;
        let mut xmm_input = [[None; 2]; Xmm::ALL.len()];
        for (input, register) in xmm_input.iter_mut().zip(Xmm::ALL).take(ARG_REGS.len()) {
            *input = [Some(register); 2];
        }
        Self {
            stack_alias,
            may_incoming: [u64::MAX; 4],
            must_incoming: [u64::MAX; 4],
            xmm_may_incoming: [XMM_LOW_64; 4],
            xmm_must_incoming: [XMM_LOW_64; 4],
            xmm_input,
            xmm0_writes: XMM0_UNOBSERVED,
            origins: aggregate::Origins::entry(),
        }
    }

    fn join(&mut self, other: Self) -> bool {
        let old = *self;
        for (current, incoming) in self.stack_alias.iter_mut().zip(other.stack_alias) {
            if *current != incoming {
                *current = StackAlias::Possible;
            }
        }
        for position in 0..ARG_REGS.len() {
            self.may_incoming[position] |= other.may_incoming[position];
            self.must_incoming[position] &= other.must_incoming[position];
            self.xmm_may_incoming[position] |= other.xmm_may_incoming[position];
            self.xmm_must_incoming[position] &= other.xmm_must_incoming[position];
        }
        for (prior, incoming) in self
            .xmm_input
            .iter_mut()
            .flatten()
            .zip(other.xmm_input.into_iter().flatten())
        {
            if *prior != incoming {
                *prior = None;
            }
        }
        self.xmm0_writes |= other.xmm0_writes;
        self.origins.join(other.origins);
        old != *self
    }

    fn alias(self, register: Gpr) -> Option<i64> {
        self.stack_alias[register as usize].offset()
    }

    fn stack_address(self, address: Address) -> StackAlias {
        let base = address
            .base
            .map_or(StackAlias::Unrelated, |reg| self.stack_alias[reg as usize]);
        if address.width == AddressWidth::W64 && address.index.is_none() {
            return base.shift(|offset| offset.checked_add(address.displacement as i64));
        }
        if address
            .index
            .is_some_and(|index| self.stack_alias[index as usize] != StackAlias::Unrelated)
        {
            return StackAlias::Possible;
        }
        base.weaken()
    }

    fn effective_stack(self, address: Address) -> Option<i64> {
        self.stack_address(address).offset()
    }

    fn indexed_stack(self, at: u64, address: Address) -> Option<IndexedAddress> {
        if let StackAlias::Indexed(origin) = self.stack_address(address) {
            return Some(origin);
        }
        let index = address.index?;
        if address.width != AddressWidth::W64
            || !matches!(address.scale, 1 | 2 | 4 | 8)
            || self.stack_alias[index as usize] != StackAlias::Unrelated
        {
            return None;
        }
        let base_offset = self
            .alias(address.base?)?
            .checked_add(address.displacement as i64)?;
        Some(IndexedAddress {
            at,
            index,
            scale: address.scale,
            base_offset,
        })
    }

    fn write_register(&mut self, register: Register, value: StackAlias) {
        let previous = &mut self.stack_alias[register.parent as usize];
        *previous = match register.part {
            RegisterPart::Full64 => value,
            RegisterPart::Low32 => value.weaken(),
            _ if *previous != StackAlias::Unrelated => StackAlias::Possible,
            _ => value.weaken(),
        };
        if let Some(index) = arg_index(register.parent) {
            let overwritten = if register.part == RegisterPart::Low32 {
                u64::MAX
            } else {
                part_mask(register.part)
            };
            self.may_incoming[index] &= !overwritten;
            self.must_incoming[index] &= !overwritten;
        }
    }

    fn write_scalar(&mut self, register: Xmm, width: ScalarWidth, clear_upper: bool) {
        let overwritten = if width == ScalarWidth::W32 && !clear_upper {
            XMM_LOW_32
        } else {
            XMM_LOW_64
        };
        self.overwrite_xmm(register, overwritten);
        self.record_scalar_result(register, width);
    }

    fn record_scalar_result(&mut self, register: Xmm, width: ScalarWidth) {
        if register == Xmm::Xmm0 {
            self.xmm0_writes = match width {
                ScalarWidth::W32 => XMM0_WRITTEN_32,
                ScalarWidth::W64 => XMM0_WRITTEN_64,
            };
        }
    }

    fn overwrite_xmm(&mut self, register: Xmm, overwritten: u8) {
        let index = register as usize;
        for (lane, input) in self.xmm_input[index].iter_mut().enumerate() {
            if overwritten & (1 << lane) != 0 {
                *input = None;
            }
        }
        if index < ARG_REGS.len() {
            self.xmm_may_incoming[index] &= !overwritten;
            self.xmm_must_incoming[index] &= !overwritten;
        }
    }

    fn write_full_xmm(&mut self, register: Xmm, input: [Option<Xmm>; 2]) {
        self.overwrite_xmm(register, XMM_LOW_64);
        self.xmm_input[register as usize] = input;
        if register == Xmm::Xmm0 {
            self.xmm0_writes = XMM0_UNOBSERVED;
        }
    }

    fn write_masked_xmm(&mut self, register: Xmm, mask: Option<VectorMask>, bits: u32) {
        if mask.is_none_or(|mask| mask.zeroing) {
            self.write_full_xmm(register, [None; 2]);
            return;
        }
        // Merging can retain only the lanes within the write's result width.
        // No tracked lane is guaranteed to retain its incoming value.
        let index = register as usize;
        self.xmm_input[index] = [None; 2];
        if index < ARG_REGS.len() {
            if bits <= 32 {
                self.xmm_may_incoming[index] &= XMM_LOW_32;
            }
            self.xmm_must_incoming[index] = 0;
        }
        if register == Xmm::Xmm0 {
            self.xmm0_writes |= XMM0_UNOBSERVED;
        }
    }

    fn merge_scalar(
        &mut self,
        destination: Xmm,
        merge: Xmm,
        source: Option<Xmm>,
        width: ScalarWidth,
    ) {
        let second_lane = match width {
            ScalarWidth::W32 => Some(merge),
            ScalarWidth::W64 => source,
        };
        let inputs = [
            source.and_then(|source| self.xmm_input[source as usize][0]),
            second_lane.and_then(|source| self.xmm_input[source as usize][1]),
        ];
        let overwritten = u8::from(source != Some(destination))
            | (u8::from(second_lane != Some(destination)) << 1);
        self.overwrite_xmm(destination, overwritten);
        self.xmm_input[destination as usize] = inputs;
        self.record_scalar_result(destination, width);
    }

    fn after(
        mut self,
        instruction: &Instruction,
        call_result: Option<ScalarWidth>,
        index_proofs: Option<IndexProofs<'_>>,
        preserve_argument_spills: bool,
        defined_bit_scan: bool,
    ) -> Self {
        let operation = &instruction.operation;
        self.origins = self.origins.after(
            operation,
            instruction.source,
            |address| self.effective_stack(address),
            self.alias(Gpr::Rsp),
            index_proofs,
            preserve_argument_spills,
        );
        match *operation {
            Operation::ScalarMove {
                destination: ScalarLocation::Xmm { register },
                source,
                width,
            } if source != (ScalarLocation::Xmm { register }) => {
                self.write_scalar(
                    register,
                    width,
                    matches!(source, ScalarLocation::Memory { .. }),
                );
            }
            Operation::MergeAvxScalar {
                destination,
                merge,
                source,
                width,
            } => {
                self.merge_scalar(destination, merge, Some(source), width);
            }
            Operation::AvxScalarArithmetic {
                destination,
                left: merge,
                width,
                ..
            }
            | Operation::AvxScalarSqrt {
                destination,
                merge,
                width,
                ..
            }
            | Operation::UnsignedToScalar {
                destination,
                merge,
                width,
                ..
            }
            | Operation::ConvertScalar {
                destination,
                merge: Some(merge),
                to: width,
                ..
            } => {
                self.merge_scalar(destination, merge, None, width);
            }
            Operation::IntegerToHalf {
                destination, merge, ..
            } => {
                let index = destination as usize;
                let upper = self.xmm_input[merge as usize][1];
                let overwritten = if merge == destination {
                    XMM_LOW_32
                } else {
                    XMM_LOW_64
                };
                let remaining = if merge == destination && index < ARG_REGS.len() {
                    self.xmm_may_incoming[index] & XMM_LOW_32
                } else {
                    0
                };
                self.overwrite_xmm(destination, overwritten);
                self.xmm_input[index][1] = upper;
                if index < ARG_REGS.len() {
                    self.xmm_may_incoming[index] |= remaining;
                }
                if destination == Xmm::Xmm0 {
                    // The result writes 16 bits, so we cannot infer a binary32/64 result.
                    self.xmm0_writes = XMM0_UNOBSERVED;
                }
            }
            Operation::LoadAvxScalar {
                destination, width, ..
            } => {
                self.write_scalar(destination, width, true);
            }
            Operation::EstimateFloat {
                destination,
                vector_width: None,
                merge,
                ..
            } => {
                if let Some(merge) = merge {
                    self.merge_scalar(destination, merge, None, ScalarWidth::W32);
                } else {
                    self.write_scalar(destination, ScalarWidth::W32, false);
                }
            }
            Operation::ScalarArithmetic {
                destination, width, ..
            }
            | Operation::ScalarSqrt {
                destination, width, ..
            }
            | Operation::FusedMultiplyAdd {
                destination,
                element_width: width,
                vector_width: None,
                ..
            }
            | Operation::SignedToScalar {
                destination, width, ..
            }
            | Operation::ConvertScalar {
                destination,
                to: width,
                merge: None,
                ..
            } => {
                self.write_scalar(destination, width, false);
            }
            Operation::EvexFusedMultiplyAdd {
                destination,
                element_width,
                lanes: 1,
                mask,
                ..
            } => {
                let index = destination as usize;
                let merge = mask.is_some_and(|mask| !mask.zeroing);
                let may_retain = if merge && index < ARG_REGS.len() {
                    self.xmm_may_incoming[index]
                } else {
                    0
                };
                let previous_result = self.xmm0_writes;
                self.write_scalar(destination, element_width, false);
                if index < ARG_REGS.len() {
                    self.xmm_may_incoming[index] |= may_retain;
                }
                if merge && destination == Xmm::Xmm0 {
                    self.xmm0_writes |= previous_result;
                }
            }
            Operation::ScalarToSigned { destination, .. }
            | Operation::ScalarToUnsigned { destination, .. }
            | Operation::HalfToInteger { destination, .. } => {
                self.write_register(destination, StackAlias::Unrelated);
            }
            Operation::XmmToBits {
                destination: Location::Register { register },
                ..
            } => {
                let alias = if register.part == RegisterPart::Full64 {
                    StackAlias::Possible
                } else {
                    StackAlias::Unrelated
                };
                self.write_register(register, alias);
            }
            Operation::MoveMask {
                destination: MaskLocation::Gpr { register },
                width,
                ..
            } => {
                let alias = if width == Width::W64 {
                    StackAlias::Possible
                } else {
                    StackAlias::Unrelated
                };
                self.write_register(register, alias);
            }
            Operation::FloatMaskCompare {
                destination,
                lhs,
                element_width: ScalarWidth::W32,
                vector_width: None,
                ..
            } => {
                let preserved = self.xmm_input[lhs as usize][1];
                let lanes = if lhs == destination {
                    XMM_LOW_32
                } else {
                    XMM_LOW_64
                };
                self.overwrite_xmm(destination, lanes);
                self.xmm_input[destination as usize][1] = preserved;
                if destination == Xmm::Xmm0 {
                    self.xmm0_writes = XMM0_UNOBSERVED;
                }
            }
            Operation::ZeroXmm { destination }
            | Operation::ZeroVector { destination }
            | Operation::BitsToXmm { destination, .. }
            | Operation::LoadXmm { destination, .. }
            | Operation::PackedDword { destination, .. }
            | Operation::ShiftXmmBytesRight { destination, .. }
            | Operation::AvxPackedArithmetic { destination, .. }
            | Operation::AvxPackedSqrt { destination, .. }
            | Operation::FusedMultiplyAdd {
                destination,
                vector_width: Some(_),
                ..
            }
            | Operation::FloatMaskCompare { destination, .. }
            | Operation::EstimateFloat { destination, .. }
            | Operation::PackedConvert { destination, .. }
            | Operation::WidenF16 { destination, .. }
            | Operation::NarrowF16 {
                destination:
                    PackedLocation::Register {
                        register: destination,
                    },
                ..
            }
            | Operation::LoadVector { destination, .. } => {
                self.write_full_xmm(destination, [None; 2])
            }
            Operation::EvexFusedMultiplyAdd {
                destination, mask, ..
            }
            | Operation::EvexPackedUnsigned {
                destination, mask, ..
            } => self.write_masked_xmm(destination, mask, 64),
            Operation::PackedHalfInteger {
                destination,
                conversion,
                lanes,
                mask,
                ..
            } => self.write_masked_xmm(
                destination,
                mask,
                conversion.widths().1.bits() * u32::from(lanes),
            ),
            Operation::CopyXmm {
                destination,
                source,
            }
            | Operation::CopyLow64BitsXmm {
                destination,
                source,
                ..
            }
            | Operation::CopyVector {
                destination,
                source,
                ..
            } if destination != source => {
                self.write_full_xmm(destination, self.xmm_input[source as usize]);
            }
            Operation::ZeroVectors => {
                for register in Xmm::LEGACY {
                    self.write_full_xmm(register, [None; 2]);
                }
            }
            Operation::SetCondition {
                destination: Location::Register { register },
                ..
            } => self.write_register(register, StackAlias::Unrelated),
            Operation::Move {
                destination: Location::Register { register },
                source,
                extend,
            } => {
                let alias = match (source, extend) {
                    (
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                        Extend::None,
                    ) if source.part == RegisterPart::Full64 => {
                        self.stack_alias[source.parent as usize]
                    }
                    // A narrowed or extended copy of a stack address (CDQE after
                    // `lea eax, [rsp+n]`) may still point into the frame.
                    (
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                        _,
                    ) => self.stack_alias[source.parent as usize].weaken(),
                    (
                        Value::Read {
                            location: Location::Memory { .. },
                        },
                        _,
                    ) if register.parent == Gpr::Rbp => {
                        // A memory reload may restore the incoming frame base.
                        StackAlias::Possible
                    }
                    _ => StackAlias::Unrelated,
                };
                if source
                    != (Value::Read {
                        location: Location::Register { register },
                    })
                    || extend != Extend::None
                {
                    self.write_register(register, alias);
                } else if register.part == RegisterPart::Low32 {
                    let alias = &mut self.stack_alias[register.parent as usize];
                    *alias = alias.weaken();
                    if let Some(index) = arg_index(register.parent) {
                        self.may_incoming[index] &= Width::W32.mask();
                        self.must_incoming[index] &= Width::W32.mask();
                    }
                }
            }
            Operation::Address {
                destination,
                address,
            } => {
                let alias = self
                    .indexed_stack(instruction.source.va, address)
                    .map_or_else(|| self.stack_address(address), StackAlias::Indexed);
                self.write_register(destination, alias);
            }
            Operation::ConditionalMove {
                destination,
                source,
                ..
            } => {
                let may_incoming = self.may_incoming;
                // Either input can survive. Two values unrelated to the stack
                // stay unrelated; anything else may point into the frame.
                let alias = match source {
                    Location::Register { register } => self.stack_alias
                        [destination.parent as usize]
                        .join(self.stack_alias[register.parent as usize]),
                    Location::Memory { .. } => StackAlias::Possible,
                };
                self.write_register(destination, alias);
                if let Some(index) = arg_index(destination.parent) {
                    self.may_incoming[index] |= may_incoming[index] & part_mask(destination.part);
                }
            }
            Operation::BitScanForward { destination, .. }
            | Operation::BitScanReverse { destination, .. }
                if defined_bit_scan =>
            {
                self.write_register(destination, StackAlias::Unrelated);
            }
            Operation::BitScanForward { destination, .. }
            | Operation::BitScanReverse { destination, .. } => {
                let may_incoming = self.may_incoming;
                self.write_register(destination, StackAlias::Possible);
                if let Some(index) = arg_index(destination.parent) {
                    self.may_incoming[index] = may_incoming[index];
                }
            }
            Operation::Update {
                destination: Location::Register { register },
                operator,
                source,
                ..
            } => {
                let alias = match (operator, source) {
                    (
                        Alu::Add | Alu::Subtract,
                        Value::Immediate {
                            bits,
                            width: Width::W64,
                        },
                    ) => self.stack_alias[register.parent as usize].shift(|base| {
                        if operator == Alu::Add {
                            base.checked_add(bits as i64)
                        } else {
                            base.checked_sub(bits as i64)
                        }
                    }),
                    _ if matches!(operator, Alu::Xor | Alu::Subtract)
                        && same_register(Location::Register { register }, source) =>
                    {
                        StackAlias::Unrelated
                    }
                    _ => self.stack_alias[register.parent as usize].weaken(),
                };
                self.write_register(register, alias);
            }
            Operation::CarryArithmetic {
                destination: destination @ Location::Register { register },
                operator,
                source,
            } => {
                let alias = if operator.operands_cancel(destination, source) {
                    StackAlias::Unrelated
                } else {
                    let rhs = match source {
                        Value::Immediate { .. } => StackAlias::Unrelated,
                        Value::Read {
                            location: Location::Register { register },
                        } => self.stack_alias[register.parent as usize],
                        Value::Read { .. } => StackAlias::Possible,
                    };
                    self.stack_alias[register.parent as usize]
                        .join(rhs)
                        .weaken()
                };
                self.write_register(register, alias);
            }
            Operation::BitComplement { destination, bit }
            | Operation::BitSet { destination, bit } => {
                let index = match bit {
                    Value::Immediate { .. } => StackAlias::Unrelated,
                    Value::Read {
                        location: Location::Register { register },
                    } => self.stack_alias[register.parent as usize],
                    Value::Read { .. } => StackAlias::Possible,
                };
                let original = self.stack_alias[destination.parent as usize];
                self.write_register(destination, original.join(index).weaken());
            }
            Operation::Shift {
                destination: Location::Register { register },
                ..
            }
            | Operation::Multiply {
                destination: register,
                ..
            }
            | Operation::BitReset {
                destination: register,
                ..
            }
            | Operation::Negate {
                destination: Location::Register { register },
            }
            | Operation::BitNot {
                destination: register,
                ..
            } => self.write_register(
                register,
                self.stack_alias[register.parent as usize].weaken(),
            ),
            Operation::FlaglessShift {
                destination,
                source,
                count,
                ..
            } => {
                let alias = match source {
                    Location::Register { register } => self.stack_alias[register.parent as usize],
                    Location::Memory { .. } => StackAlias::Possible,
                };
                self.write_register(
                    destination,
                    alias.join(self.stack_alias[count.parent as usize]).weaken(),
                );
            }
            Operation::FlaglessRotateRight {
                destination,
                source,
                count,
            } => {
                let alias = match source {
                    Location::Register { register }
                        if count == 0 && register.part == RegisterPart::Full64 =>
                    {
                        self.stack_alias[register.parent as usize]
                    }
                    Location::Register { register } => {
                        self.stack_alias[register.parent as usize].weaken()
                    }
                    Location::Memory { .. } => StackAlias::Possible,
                };
                self.write_register(destination, alias);
            }
            Operation::CarryRotate {
                destination: Location::Register { register },
                count,
                ..
            } => {
                // CF can carry a bit extracted from an address. The frame
                // analysis does not track provenance through flag values.
                let alias = if count.immediate().is_some_and(|count| {
                    ShiftCount::carry_rotation_distance(register.part.width(), count) == 0
                }) {
                    self.stack_alias[register.parent as usize].weaken()
                } else {
                    StackAlias::Possible
                };
                self.write_register(register, alias);
            }
            Operation::DoubleShift {
                destination: Location::Register { register },
                source,
                count,
                ..
            } => {
                let mut alias = self.stack_alias[register.parent as usize];
                if count != ShiftCount::Immediate(0) {
                    alias = alias.join(self.stack_alias[source.parent as usize]);
                }
                if count == ShiftCount::Cl {
                    alias = alias.join(self.stack_alias[Gpr::Rcx as usize]);
                }
                self.write_register(register, alias.weaken());
            }
            Operation::WideMultiply { factor, .. } => {
                let (low, high) = accumulator_halves(factor.width());
                let unrelated = self.stack_alias[low.parent as usize] == StackAlias::Unrelated
                    && matches!(factor, Location::Register { register }
                        if self.stack_alias[register.parent as usize] == StackAlias::Unrelated);
                let alias = if unrelated {
                    StackAlias::Unrelated
                } else {
                    StackAlias::Possible
                };
                self.write_register(low, alias);
                self.write_register(high, alias);
            }
            Operation::UnsignedDivide {
                divisor: Location::Register { register: divisor },
            } if matches!(divisor.part, RegisterPart::Low32 | RegisterPart::Full64) => {
                let (low, high) = accumulator_halves(divisor.part.width());
                let unrelated = [low, high, divisor].into_iter().all(|register| {
                    self.stack_alias[register.parent as usize] == StackAlias::Unrelated
                });
                let alias = if unrelated {
                    StackAlias::Unrelated
                } else {
                    StackAlias::Possible
                };
                self.write_register(low, alias);
                self.write_register(high, alias);
            }
            Operation::SignExtendDividend { .. }
            | Operation::SignedDivide { .. }
            | Operation::UnsignedDivide { .. } => {
                for register in flow::written_registers(operation).into_iter().flatten() {
                    self.write_register(register, StackAlias::Possible);
                }
            }
            Operation::RepeatByte { .. } => {
                for register in flow::written_registers(operation).into_iter().flatten() {
                    self.write_register(register, StackAlias::Possible);
                }
            }
            Operation::Push { .. } => {
                let rsp = &mut self.stack_alias[Gpr::Rsp as usize];
                *rsp = rsp.shift(|rsp| rsp.checked_sub(8));
            }
            Operation::Pop { destination } => {
                let rsp = &mut self.stack_alias[Gpr::Rsp as usize];
                *rsp = rsp.shift(|rsp| rsp.checked_add(8));
                let alias = if destination.parent == Gpr::Rbp {
                    StackAlias::Possible
                } else {
                    StackAlias::Unrelated
                };
                self.write_register(destination, alias);
            }
            Operation::Call { .. } => {
                for register in VOLATILE_REGS {
                    let alias = &mut self.stack_alias[register as usize];
                    *alias = alias.weaken();
                }
                self.must_incoming = [0; 4];
                self.xmm_must_incoming = [0; 4];
                self.xmm_input[..=Xmm::Xmm5 as usize].fill([None; 2]);
                self.xmm_input[Xmm::LEGACY.len()..].fill([None; 2]);
                self.xmm0_writes = match call_result {
                    Some(ScalarWidth::W32) => XMM0_WRITTEN_32,
                    Some(ScalarWidth::W64) => XMM0_WRITTEN_64,
                    None => XMM0_UNOBSERVED,
                };
            }
            _ => {}
        }
        self.origins.keep_live_stack(self.alias(Gpr::Rsp));
        self
    }
}

/// Source register of each low 32-bit lane after one instruction, when proven.
pub(super) fn xmm_low_inputs(instruction: &Instruction) -> [[Option<Xmm>; 2]; Xmm::ALL.len()] {
    let mut state = State::entry();
    state.xmm_input = Xmm::ALL.map(|register| [Some(register); 2]);
    let mut inputs = state.after(instruction, None, None, false, false).xmm_input;
    if let Operation::ScalarMove {
        destination: ScalarLocation::Xmm {
            register: destination,
        },
        source: ScalarLocation::Xmm { register: source },
        width,
    } = instruction.operation
    {
        inputs[destination as usize][0] = Some(source);
        if width == ScalarWidth::W64 {
            inputs[destination as usize][1] = Some(source);
        }
    }
    inputs
}

pub(super) fn arg_index(register: Gpr) -> Option<usize> {
    ARG_REGS.iter().position(|argument| *argument == register)
}

fn part_mask(part: RegisterPart) -> u64 {
    part.width().mask() << if part == RegisterPart::High8 { 8 } else { 0 }
}

struct Flow {
    before: Vec<Option<State>>,
    missing_edge: bool,
    budget_exhausted: bool,
}

fn private_slot(state: State, address: Address, width: Width) -> Option<i64> {
    if address.width != AddressWidth::W64
        || address.base != Some(Gpr::Rsp)
        || address.index.is_some()
    {
        return None;
    }
    let offset = state.effective_stack(address)?;
    let end = offset.checked_add(i64::from(width.bits() / 8))?;
    (offset >= state.alias(Gpr::Rsp)? && (end <= 0 || (offset >= 8 && end <= 8 + WIN64_HOME_BYTES)))
        .then_some(offset)
}

fn follow(
    function: &Function,
    entry_state: State,
    call_result: impl Fn(u64) -> Option<ScalarWidth>,
    index_proofs: Option<IndexProofs<'_>>,
    preserve_argument_spills: Option<&dyn Fn(u64) -> bool>,
    cancel: Cancellation<'_>,
) -> Result<Flow, Cancelled> {
    let instructions = &function.instructions;
    let nonzero_scans = if hardware_divide::Nonzero::has_register_scan(function) {
        let layout = flow::Layout::new(function, cancel)?;
        let ssa = flow::Ssa::build_with_opaque_calls(&layout, cancel)?;
        hardware_divide::Nonzero::collect(&layout, &ssa, cancel)?
    } else {
        hardware_divide::Nonzero::default()
    };
    let mut flow = Flow {
        before: vec![None; instructions.len()],
        missing_edge: false,
        budget_exhausted: false,
    };
    let find = |va| instructions.binary_search_by_key(&va, |instruction| instruction.source.va);
    let Ok(entry) = find(function.entry_va) else {
        flow.missing_edge = true;
        return Ok(flow);
    };
    flow.before[entry] = Some(entry_state);
    let mut queued = vec![false; instructions.len()];
    queued[entry] = true;
    let mut queue = VecDeque::from([entry]);
    // The lattice can lose precision at loops and joins. Bound work even for
    // hostile branch graphs, and downgrade evidence if iteration is incomplete.
    let mut remaining = instructions.len() * 16;
    while let Some(index) = queue.pop_front() {
        cancel.check()?;
        let instruction = &instructions[index];
        let targets = function.successors(instruction);
        let cost = 1 + targets.cases.len();
        if cost > remaining {
            flow.budget_exhausted = true;
            break;
        }
        remaining -= cost;
        queued[index] = false;
        flow.missing_edge |= targets.unresolved;
        let preserves_spills = matches!(instruction.operation, Operation::Call { .. })
            && preserve_argument_spills.is_some_and(|preserves| preserves(instruction.source.va));
        let state = flow.before[index]
            .expect("only reached states are queued")
            .after(
                instruction,
                call_result(instruction.source.va),
                index_proofs,
                preserves_spills,
                nonzero_scans.proves_scan(index, &instruction.operation),
            );
        for target in targets.addresses() {
            let Ok(target) = find(target) else {
                flow.missing_edge = true;
                continue;
            };
            let changed = match &mut flow.before[target] {
                Some(existing) => existing.join(state),
                slot @ None => {
                    *slot = Some(state);
                    true
                }
            };
            if changed && !queued[target] {
                queue.push_back(target);
                queued[target] = true;
            }
        }
    }
    Ok(flow)
}

pub(crate) struct ArgumentAddressWrite {
    pub(crate) store: Source,
    pub(crate) address_load: Source,
    pub(crate) position: u8,
    pub(crate) object_offset: u32,
    pub(crate) address_va: u64,
}

/// Find full-width stores of a fixed effective address into the original
/// argument object. Reuse ordinary frame origins, including their conservative
/// spill invalidation. The caller separately verifies the address's meaning.
pub(crate) fn argument_address_writes(
    layout: &flow::Layout<'_>,
    ssa: &flow::Ssa,
    entry_prefix_only: bool,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentAddressWrite>, Cancelled> {
    let function = layout.function;
    if layout.overlapping || function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(Vec::new());
    }
    let flow = follow(function, State::entry(), |_| None, None, None, cancel)?;
    if flow.budget_exhausted || (flow.missing_edge && !entry_prefix_only) {
        return Ok(Vec::new());
    }
    let prefix = if entry_prefix_only {
        let Some(entry) = layout.index(function.entry_va) else {
            return Ok(Vec::new());
        };
        if !layout.predecessors[entry].is_empty() {
            return Ok(Vec::new());
        }
        // A recognized destructor can tail-jump out of its procedure.
        // Keep facts from the single-entry linear prefix before a call or join.
        let mut end = entry;
        while end + 1 < function.instructions.len()
            && layout.falls_through(end)
            && layout.has_incoming(end + 1, &[end])
            && !matches!(function.instructions[end].operation, Operation::Call { .. })
        {
            cancel.check()?;
            end += 1;
        }
        Some(entry..=end)
    } else {
        None
    };
    let mut writes = Vec::new();
    for (at, (state, instruction)) in flow
        .before
        .into_iter()
        .zip(&function.instructions)
        .enumerate()
    {
        cancel.check()?;
        if prefix.as_ref().is_some_and(|prefix| !prefix.contains(&at)) {
            continue;
        }
        let Operation::Move {
            destination:
                Location::Memory {
                    address,
                    width: Width::W64,
                },
            source:
                Value::Read {
                    location: Location::Register { register },
                },
            extend: Extend::None,
        } = instruction.operation
        else {
            continue;
        };
        if register.part != RegisterPart::Full64 {
            continue;
        }
        let Some((argument, object_offset)) = state.and_then(|state| {
            state
                .origins
                .direct_argument_address(address, instruction.source)
        }) else {
            continue;
        };
        let Some(flow::Definition::Write(load)) = ssa.register(at, register.parent) else {
            continue;
        };
        let producer = &function.instructions[load];
        let Operation::Address {
            destination,
            address:
                Address {
                    width: AddressWidth::W64,
                    base: None,
                    index: None,
                    displacement: address_va,
                    ..
                },
        } = producer.operation
        else {
            continue;
        };
        if destination == register {
            writes.push(ArgumentAddressWrite {
                store: instruction.source,
                address_load: producer.source,
                position: argument,
                object_offset,
                address_va,
            });
        }
    }
    Ok(writes)
}

pub(crate) struct ArgumentVirtualCall {
    pub(crate) call: Source,
    pub(crate) vptr_load: Source,
    pub(crate) slot_load: Source,
    pub(crate) position: u8,
    pub(crate) object_offset: u32,
    pub(crate) slot_offset: u32,
    pub(crate) nullable_base_cast: Option<Source>,
}

/// Track the two pointer reads and the exact subobject passed in RCX.
pub(crate) fn argument_virtual_calls(
    layout: &flow::Layout<'_>,
    nullable_casts: Option<&flow::Ssa>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentVirtualCall>, Cancelled> {
    let function = layout.function;
    if layout.overlapping || function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(Vec::new());
    }
    let flow = follow(function, State::entry(), |_| None, None, None, cancel)?;
    if flow.missing_edge || flow.budget_exhausted {
        return Ok(Vec::new());
    }
    let mut calls = Vec::new();
    for (state, instruction) in flow.before.iter().zip(&function.instructions) {
        cancel.check()?;
        if let Some(state) = state
            && let Some(call) = virtual_call(layout, *state, instruction)
        {
            calls.push(call);
        }
    }
    if let Some(ssa) = nullable_casts {
        nullable_receiver::collect(&mut calls, layout, ssa, &flow, cancel)?;
    }
    Ok(calls)
}

fn virtual_call(
    layout: &flow::Layout<'_>,
    state: State,
    instruction: &Instruction,
) -> Option<ArgumentVirtualCall> {
    let Operation::Call {
        target: Target::Indirect { location },
        ..
    } = instruction.operation
    else {
        return None;
    };
    let (register, call_load) = match location {
        Location::Memory {
            address:
                Address {
                    width: AddressWidth::W64,
                    base: Some(base),
                    index: None,
                    displacement,
                    ..
                },
            width: Width::W64,
        } => (
            base,
            Some((instruction.source.va, u32::try_from(displacement).ok()?)),
        ),
        Location::Register { register } if register.part == RegisterPart::Full64 => {
            (register.parent, None)
        }
        _ => return None,
    };
    let (position, mut path) = state.origins.argument_pointer_loads(register)?;
    let (vptr_va, object_offset) = path.next()?;
    let (slot_va, slot_offset) = call_load.or_else(|| path.next())?;
    let rcx = Address {
        width: AddressWidth::W64,
        base: Some(Gpr::Rcx),
        index: None,
        scale: 1,
        displacement: 0,
    };
    if path.next().is_some()
        || !slot_offset.is_multiple_of(8)
        || state
            .origins
            .direct_argument_address(rcx, instruction.source)
            != Some((position, object_offset))
    {
        return None;
    }
    let instructions = &layout.function.instructions;
    Some(ArgumentVirtualCall {
        call: instruction.source,
        vptr_load: instructions[layout.index(vptr_va)?].source,
        slot_load: instructions[layout.index(slot_va)?].source,
        position,
        object_offset,
        slot_offset,
        nullable_base_cast: None,
    })
}

/// Check whether stack-state propagation reached a fixed point over the
/// function's edges, independently of operand classification.
pub(crate) fn stack_flow_complete(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let flow = follow(function, State::entry(), |_| None, None, None, cancel)?;
    Ok(!flow.missing_edge && !flow.budget_exhausted)
}

pub(super) fn scalar_result_through_calls(
    function: &Function,
    call_results: &BTreeMap<u64, ScalarWidth>,
    cancel: Cancellation<'_>,
) -> Result<Option<ScalarWidth>, Cancelled> {
    let flow = follow(
        function,
        State::entry(),
        |source| call_results.get(&source).copied(),
        None,
        None,
        cancel,
    )?;
    if flow.missing_edge || flow.budget_exhausted {
        return Ok(None);
    }
    let mut returns = 0;
    for (state, instruction) in flow.before.into_iter().zip(&function.instructions) {
        cancel.check()?;
        if let Some(state) = state
            && matches!(instruction.operation, Operation::Return { .. })
        {
            returns |= state.xmm0_writes;
        }
    }
    Ok(scalar_result_width(returns))
}

fn scalar_result_width(writes: u8) -> Option<ScalarWidth> {
    match writes {
        XMM0_WRITTEN_32 => Some(ScalarWidth::W32),
        XMM0_WRITTEN_64 => Some(ScalarWidth::W64),
        _ => None,
    }
}

/// Collect bounded accesses to incoming pointer objects, assuming they are
/// separate from this frame's private storage. The caller must verify every
/// memory operand and rule out exposing the frame's address. An index resolver
/// must prove the full register value at the index's evaluation instruction.
/// For a closed leaf, the matching guarded layout permits indexed argument
/// accesses after proving their ranges. Those stores preserve private spills
/// under the same separation assumption.
/// Indirect reads additionally rely on entry memory being separate from the
/// private frame (A2). They carry no size or relocation proof for the pointee.
/// The proof collector permits fixed pointee reads with an exclusive end up
/// to `u32::MAX`. The diagnostic layout keeps its own smaller bound.
/// A call-site predicate can preserve argument spills above a closed local
/// call's home area. The predicate guarantees that a returning call restores
/// RSP and limits writes to its own frame and home slots.
pub(crate) fn closed_call_argument_accesses(
    function: &Function,
    maximum_object_bytes: Option<u32>,
    resolve_index: IndexResolver<'_>,
    include_indirect_reads: bool,
    preserve_argument_spills: Option<&dyn Fn(u64) -> bool>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentAccess>, Cancelled> {
    let (fields, _) = collect_argument_accesses(
        function,
        ArgumentAccessPolicy {
            maximum_object_bytes,
            resolve_index: Some(resolve_index),
            guarded_layout: None,
            include_indirect_reads,
            preserve_argument_spills,
            call_boundary: None,
            varying_offsets: false,
            approved_indexed: &[],
            private_writes: None,
        },
        cancel,
    )?;
    Ok(fields)
}

/// Identify exact entry addresses passed to cursor callees. This proves
/// pointer identity without making a claim about an accessible span. A1
/// applies to every byte accessed by the callee, including loop iterations.
pub(crate) fn closed_call_cursor_roots(
    function: &Function,
    ssa: &flow::Ssa,
    accesses: &[(usize, Gpr)],
    lengths: &BTreeMap<u64, Gpr>,
    preserves_spills: &dyn Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Option<[bool; 4]>, Cancelled> {
    let mut roots = [false; 4];
    if accesses.is_empty() {
        return Ok(Some(roots));
    }
    let flow = follow(
        function,
        State::entry(),
        |_| None,
        None,
        Some(preserves_spills),
        cancel,
    )?;
    if flow.missing_edge || flow.budget_exhausted {
        return Ok(None);
    }
    let entry_argument = |at: usize, register| {
        let operand = Value::Read {
            location: Location::Register {
                register: Register {
                    parent: register,
                    part: RegisterPart::Full64,
                },
            },
        };
        flow.before[at].and_then(|state| {
            state
                .origins
                .entry_argument(operand, function.instructions[at].source, |_| None)
        })
    };
    for &(at, register) in accesses {
        cancel.check()?;
        let Some(position) = entry_argument(at, register).or_else(|| {
            if lengths.is_empty() {
                return None;
            }
            length_cursor::root(
                function,
                ssa,
                (at, register),
                lengths,
                &entry_argument,
                preserves_spills,
            )
        }) else {
            return Ok(None);
        };
        roots[usize::from(position - 1)] = true;
    }
    Ok(Some(roots))
}

/// Bound nested accesses within this function's entry objects. The caller
/// supplies a proof for every call that can preserve private argument spills.
pub(crate) fn closed_call_pointer_sizes(
    function: &Function,
    accesses: &[(usize, Gpr, u32)],
    resolve_index: IndexResolver<'_>,
    preserves_spills: &dyn Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Option<[Option<u32>; 4]>, Cancelled> {
    if accesses.is_empty() {
        return Ok(Some([None; 4]));
    }
    // The enclosing proof checks each write, including nested effects, before
    // relying on the separation of entry objects from this activation.
    let mut entry = State::entry();
    entry.origins.assume_disjoint_argument_writes(None);
    let flow = follow(
        function,
        entry,
        |_| None,
        Some(IndexProofs {
            constants: Some(resolve_index),
            ranges: None,
            private_writes: None,
        }),
        Some(preserves_spills),
        cancel,
    )?;
    if flow.missing_edge || flow.budget_exhausted {
        return Ok(None);
    }
    let fixed = fixed_call_pointer_sizes(
        function,
        &flow,
        accesses,
        resolve_index,
        preserves_spills,
        cancel,
    )?;
    if fixed.is_some()
        || !function.instructions.iter().any(|instruction| {
            let target = match instruction.operation {
                Operation::Branch { target_va, .. } => target_va,
                Operation::Jump {
                    target: Target::Direct { va },
                } => va,
                _ => return false,
            };
            target <= instruction.source.va
        })
    {
        return Ok(fixed);
    }
    call_cursor::prove(function, &flow, accesses, preserves_spills, cancel)
}

fn fixed_call_pointer_sizes(
    function: &Function,
    flow: &Flow,
    accesses: &[(usize, Gpr, u32)],
    resolve_index: IndexResolver<'_>,
    preserves_spills: &dyn Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Option<[Option<u32>; 4]>, Cancelled> {
    let mut sizes = [None; 4];
    let mut indexed = Vec::new();
    let mut requests = Vec::new();
    for &(at, register, bytes) in accesses {
        cancel.check()?;
        let Some(state) = flow.before.get(at).copied().flatten() else {
            return Ok(None);
        };
        let Some((position, offset, index)) = state.origins.direct_argument_origin(
            Address {
                width: AddressWidth::W64,
                base: Some(register),
                index: None,
                scale: 1,
                displacement: 0,
            },
            function.instructions[at].source,
        ) else {
            return Ok(None);
        };
        let bound = &mut sizes[usize::from(position - 1)];
        let Some(index) = index else {
            if !extend_pointer_size(bound, i128::from(offset), i128::from(offset), bytes) {
                return Ok(None);
            }
            continue;
        };
        if let Some(value) = resolve_index(index) {
            let start = i128::from(offset) + i128::from(value as i64) * i128::from(index.stride);
            if !extend_pointer_size(bound, start, start, bytes) {
                return Ok(None);
            }
            continue;
        }
        let Ok(at) = function
            .instructions
            .binary_search_by_key(&index.source.va, |i| i.source.va)
        else {
            return Ok(None);
        };
        if function.instructions[at].source != index.source {
            return Ok(None);
        }
        requests.push((at, index.register));
        indexed.push((position, offset, index.stride, bytes));
    }
    if !requests.is_empty() {
        let ranges =
            selfcheck::prove_index_ranges(function, &requests, Some(preserves_spills), cancel)?;
        for ((position, offset, scale, bytes), range) in indexed.into_iter().zip(ranges) {
            cancel.check()?;
            let Some((min, max)) = range else {
                return Ok(None);
            };
            if max > i64::MAX as u64 {
                return Ok(None);
            }
            let relative = |index| i128::from(offset) + i128::from(index) * i128::from(scale);
            if !extend_pointer_size(
                &mut sizes[usize::from(position - 1)],
                relative(min),
                relative(max),
                bytes,
            ) {
                return Ok(None);
            }
        }
    }
    Ok(Some(sizes))
}

fn extend_pointer_size(bound: &mut Option<u32>, start: i128, last: i128, bytes: u32) -> bool {
    let Ok(end) = u32::try_from(last + i128::from(bytes)) else {
        return false;
    };
    if start < 0 {
        return false;
    }
    *bound = Some(bound.unwrap_or(0).max(end));
    true
}

/// End of the outgoing stack area for a proved returning call. The
/// enclosing projection checks all writes outside that area.
pub(crate) type CallSpillBoundary<'a> = &'a dyn Fn(u64) -> Option<i64>;

/// Prove the input identities and range of a saved unsigned count. The
/// caller checks the matching reloads and all non-frame memory effects
/// before using this fact to promote stack slots.
pub(crate) fn guarded_entry_partition(
    layout: &flow::Layout<'_>,
    subtraction: (usize, Gpr, Gpr),
    addition: (usize, Gpr),
    call_boundary: CallSpillBoundary<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let flow = follow(
        layout.function,
        State::entry(),
        |_| None,
        None,
        None,
        cancel,
    )?;
    if flow.missing_edge || flow.budget_exhausted {
        return Ok(false);
    }
    argument_ranges::prove_entry_partition(
        layout,
        &flow.before,
        subtraction,
        addition,
        call_boundary,
        cancel,
    )
}

/// C keeps the original operand, so an argument cursor can remain usable
/// without the exact field offset required by layout and call summaries.
pub(crate) fn c_argument_accesses(
    function: &Function,
    resolve_index: IndexResolver<'_>,
    guarded_layout: Option<&flow::Layout<'_>>,
    include_indirect_reads: bool,
    preserve_argument_spills: Option<&dyn Fn(u64) -> bool>,
    call_boundary: CallSpillBoundary<'_>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
    let (fields, mut cursors) = collect_argument_accesses(
        function,
        ArgumentAccessPolicy {
            maximum_object_bytes: None,
            resolve_index: Some(resolve_index),
            guarded_layout,
            include_indirect_reads,
            preserve_argument_spills,
            call_boundary: guarded_layout.map(|_| call_boundary),
            // The renderer supplies this layout for a private frame with
            // no calls or a preservation proof for each returning call.
            varying_offsets: true,
            approved_indexed: &[],
            private_writes: None,
        },
        cancel,
    )?;
    cursors.extend(
        fields
            .into_iter()
            .map(|access| ArgumentMemoryAccess::from(access.field)),
    );
    Ok(cursors)
}

/// Direct input reads for a leaf whose C projection has already proved every
/// indexed stack operand and confined all materialized stack addresses.
pub(crate) fn c_buffer_argument_reads(
    layout: &flow::Layout<'_>,
    approved_indexed: &[IndexedStackAccess],
    resolve_index: IndexResolver<'_>,
    private_writes: PrivateWriteBounds<'_>,
    preserve_argument_spills: &dyn Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
    let (fields, mut cursors) = guarded_buffer_argument_accesses(
        layout,
        approved_indexed,
        resolve_index,
        private_writes,
        preserve_argument_spills,
        cancel,
    )?;
    cursors.extend(
        fields
            .into_iter()
            .map(|access| ArgumentMemoryAccess::from(access.field)),
    );
    cursors.retain(|access| access.kind == AccessKind::Read);
    Ok(cursors)
}

/// Collect external accesses after the consumer verifies every private buffer
/// operand and confines its address uses and writes.
pub(crate) fn guarded_buffer_argument_accesses(
    layout: &flow::Layout<'_>,
    approved_indexed: &[IndexedStackAccess],
    resolve_index: IndexResolver<'_>,
    private_writes: PrivateWriteBounds<'_>,
    preserve_argument_spills: &dyn Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<(Vec<ArgumentAccess>, Vec<ArgumentMemoryAccess>), Cancelled> {
    collect_argument_accesses(
        layout.function,
        ArgumentAccessPolicy {
            maximum_object_bytes: None,
            resolve_index: Some(resolve_index),
            guarded_layout: Some(layout),
            include_indirect_reads: false,
            preserve_argument_spills: Some(preserve_argument_spills),
            call_boundary: None,
            varying_offsets: true,
            approved_indexed,
            private_writes: Some(private_writes),
        },
        cancel,
    )
}

/// Interprocedural use of the guarded frame walk for direct argument accesses.
/// Conventional Win64 frame separation keeps input-derived addresses outside
/// the activation's private slots (A1).
/// The caller verifies every memory operand and constrains which cursor
/// writes are admissible. Only the fixed accesses supply finite sizes.
pub(crate) fn closed_leaf_argument_accesses(
    layout: &flow::Layout<'_>,
    maximum_object_bytes: Option<u32>,
    resolve_index: IndexResolver<'_>,
    preserve_argument_spills: Option<&dyn Fn(u64) -> bool>,
    cancel: Cancellation<'_>,
) -> Result<(Vec<ArgumentAccess>, Vec<ArgumentMemoryAccess>), Cancelled> {
    collect_argument_accesses(
        layout.function,
        ArgumentAccessPolicy {
            maximum_object_bytes,
            resolve_index: Some(resolve_index),
            guarded_layout: Some(layout),
            include_indirect_reads: false,
            preserve_argument_spills,
            call_boundary: None,
            varying_offsets: true,
            approved_indexed: &[],
            private_writes: None,
        },
        cancel,
    )
}

struct ArgumentAccessPolicy<'a> {
    maximum_object_bytes: Option<u32>,
    resolve_index: Option<IndexResolver<'a>>,
    guarded_layout: Option<&'a flow::Layout<'a>>,
    include_indirect_reads: bool,
    preserve_argument_spills: Option<&'a dyn Fn(u64) -> bool>,
    call_boundary: Option<CallSpillBoundary<'a>>,
    varying_offsets: bool,
    approved_indexed: &'a [IndexedStackAccess],
    private_writes: Option<PrivateWriteBounds<'a>>,
}

fn collect_argument_accesses(
    function: &Function,
    policy: ArgumentAccessPolicy<'_>,
    cancel: Cancellation<'_>,
) -> Result<(Vec<ArgumentAccess>, Vec<ArgumentMemoryAccess>), Cancelled> {
    let ArgumentAccessPolicy {
        maximum_object_bytes,
        resolve_index,
        guarded_layout,
        include_indirect_reads,
        preserve_argument_spills,
        call_boundary,
        varying_offsets,
        approved_indexed,
        private_writes,
    } = policy;
    let mut entry = State::entry();
    entry
        .origins
        .assume_disjoint_argument_writes(maximum_object_bytes);
    let guarded_layout = guarded_layout
        .filter(|layout| std::ptr::eq(layout.function, function) && !layout.overlapping);
    if varying_offsets && guarded_layout.is_some() {
        entry.origins.allow_varying_offsets();
    }
    let constants = if varying_offsets {
        guarded_layout.and(resolve_index)
    } else {
        resolve_index
    };
    let fixed_proofs = IndexProofs {
        constants,
        ranges: None,
        private_writes,
    };
    let mut flow = follow(
        function,
        entry,
        |_| None,
        Some(fixed_proofs),
        preserve_argument_spills,
        cancel,
    )?;
    if flow.missing_edge || flow.budget_exhausted {
        return Ok((Vec::new(), Vec::new()));
    }
    let ranges = if let Some(layout) = guarded_layout {
        argument_ranges::Ranges::recover(
            layout,
            &flow.before,
            call_boundary,
            private_writes,
            cancel,
        )?
    } else {
        argument_ranges::Ranges::default()
    };
    if !ranges.is_empty() {
        let index_proofs = IndexProofs {
            constants,
            ranges: Some(&ranges),
            private_writes,
        };
        flow = follow(
            function,
            entry,
            |_| None,
            Some(index_proofs),
            preserve_argument_spills,
            cancel,
        )?;
        if flow.missing_edge || flow.budget_exhausted {
            return Ok((Vec::new(), Vec::new()));
        }
    }
    let mut evidence = Evidence::default();
    evidence.objects.allow_large_pointee_offsets = include_indirect_reads;
    for (state, instruction) in flow.before.iter().copied().zip(&function.instructions) {
        cancel.check()?;
        if let Some(state) = state {
            evidence.collect(state, instruction);
        }
    }
    if evidence.unresolved_stack_operand
        || evidence.pending_indexed_stack.iter().any(|pending| {
            !approved_indexed.iter().any(|approved| {
                approved.source == pending.source
                    && approved.address == pending.address
                    && approved.width == pending.width
                    && approved.kind == pending.kind
            })
        })
    {
        return Ok((Vec::new(), Vec::new()));
    }
    let prove_bound = |index| {
        let layout = guarded_layout?;
        argument_bounds::prove(layout, &flow.before, index)
    };
    let (fields, mut cursors) = evidence.objects.argument_accesses(
        maximum_object_bytes,
        resolve_index,
        prove_bound,
        &ranges,
        include_indirect_reads,
        cancel,
    )?;
    if varying_offsets && let Some(layout) = guarded_layout {
        for access in fill_loops::accesses(layout, &flow.before, cancel)? {
            if !cursors.iter().any(|known| {
                known.source == access.source
                    && known.address == access.address
                    && known.width == access.width
                    && known.kind == access.kind
            }) {
                cursors.push(access);
            }
        }
    }
    Ok((fields, cursors))
}

#[derive(Default)]
struct Evidence {
    register_uses: [Vec<RegisterUse>; 4],
    scalar_arguments: Vec<ScalarArgument>,
    scalar_returns: u8,
    slots: BTreeMap<(i64, u32), StackSlot>,
    unresolved_stack_operand: bool,
    pending_indexed_stack: Vec<PendingStackAccess>,
    objects: aggregate::Observations,
    reserved_stack: BTreeMap<i64, i64>,
    uncertain_stack: bool,
}

struct PendingStackAccess {
    source: Source,
    address: Address,
    width: Width,
    kind: AccessKind,
    rsp: i64,
    calculation: IndexedAddress,
}

impl Evidence {
    fn reserve_stack(&mut self, start: Option<i64>, bytes: i64) {
        let Some((start, end)) =
            start.and_then(|start| start.checked_add(bytes).map(|end| (start, end)))
        else {
            self.uncertain_stack = true;
            return;
        };
        self.reserved_stack
            .entry(start)
            .and_modify(|known| *known = (*known).max(end))
            .or_insert(end);
    }

    fn prove_indexed_stack(
        &mut self,
        function: &Function,
        stack_states: &[StackState],
        cancel: Cancellation<'_>,
    ) -> Result<Vec<IndexedStackAccess>, Cancelled> {
        let pending = std::mem::take(&mut self.pending_indexed_stack);
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let requests: Option<Vec<_>> = pending
            .iter()
            .map(|access| {
                let at = function
                    .instructions
                    .binary_search_by_key(&access.calculation.at, |instruction| {
                        instruction.source.va
                    })
                    .ok()?;
                Some((at, access.calculation.index))
            })
            .collect();
        let Some(requests) = requests else {
            self.unresolved_stack_operand = true;
            return Ok(Vec::new());
        };
        let ranges = selfcheck::prove_stack_index_ranges(
            function,
            &requests,
            stack_states,
            &self.slots,
            cancel,
        )?;
        let mut proved = Vec::new();
        for (access, range) in pending.into_iter().zip(ranges) {
            cancel.check()?;
            let Some((minimum, maximum)) = range else {
                self.unresolved_stack_operand = true;
                continue;
            };
            let base = i128::from(access.calculation.base_offset);
            let scale = i128::from(access.calculation.scale);
            let start = base + i128::from(minimum) * scale;
            let end = base + i128::from(maximum) * scale + i128::from(access.width.bits() / 8);
            if start < i128::from(access.rsp) || end > 0 {
                self.unresolved_stack_operand = true;
                continue;
            }
            // The extent falls between the known i64 stack position and zero.
            let (entry_start, entry_end) = (start as i64, end as i64);
            let Some(bytes) = entry_end.checked_sub(entry_start) else {
                self.unresolved_stack_operand = true;
                continue;
            };
            self.reserve_stack(Some(entry_start), bytes);
            proved.push(IndexedStackAccess {
                source: access.source,
                address: access.address,
                width: access.width,
                kind: access.kind,
                entry_start,
                entry_end,
            });
        }
        Ok(proved)
    }

    fn register_read(&mut self, state: State, source: Source, register: Register) {
        let Some(index) = arg_index(register.parent) else {
            return;
        };
        let mask = part_mask(register.part);
        if state.may_incoming[index] & mask == 0 {
            return;
        }
        let incoming = match state.must_incoming[index] & mask {
            0 => IncomingBits::Possible,
            all if all == mask => IncomingBits::All,
            _ => IncomingBits::Some,
        };
        let use_ = RegisterUse {
            source,
            part: register.part,
            incoming,
        };
        if !self.register_uses[index]
            .iter()
            .rev()
            .take_while(|prior| prior.source == source)
            .any(|prior| prior == &use_)
        {
            self.register_uses[index].push(use_);
        }
    }

    fn stack(
        &mut self,
        state: State,
        source: Source,
        offset: i64,
        width: AccessWidth,
        kind: AccessKind,
    ) {
        let (width, byte_width) = match width {
            AccessWidth::AddressOnly => (None, None),
            AccessWidth::Scalar(width) => (Some(width), None),
            AccessWidth::Packed(bytes) => (None, Some(bytes)),
        };
        let bits = width.map_or_else(|| u32::from(byte_width.unwrap_or(0)) * 8, Width::bits);
        let bytes = i64::from((bits / 8).max(1));
        let Some(end) = offset.checked_add(bytes) else {
            return;
        };
        let region =
            if offset < 0 && end <= 0 && state.alias(Gpr::Rsp).is_some_and(|rsp| rsp <= offset) {
                StackRegion::Local
            } else if offset >= 0 && end <= 8 {
                StackRegion::ReturnAddress
            } else if offset >= 8 && offset / 8 == (end - 1) / 8 {
                if offset < 40 {
                    StackRegion::RegisterHome {
                        position: (offset / 8) as u8,
                    }
                } else {
                    StackRegion::IncomingArgument {
                        position: (offset / 8) as u64,
                    }
                }
            } else {
                StackRegion::Unclassified
            };
        let slot = self
            .slots
            .entry((offset, bits))
            .or_insert_with(|| StackSlot {
                entry_offset: offset,
                width,
                byte_width,
                region,
                accesses: Vec::new(),
            });
        if slot.region != region {
            slot.region = StackRegion::Unclassified;
        }
        let access = StackAccess { source, kind };
        if slot.accesses.last() != Some(&access) {
            slot.accesses.push(access);
        }
    }

    fn address(
        &mut self,
        state: State,
        source: Source,
        address: Address,
        width: Option<Width>,
        kind: AccessKind,
    ) {
        self.memory_access(
            state,
            source,
            address,
            width.map_or(AccessWidth::AddressOnly, AccessWidth::Scalar),
            kind,
        );
    }

    fn memory_access(
        &mut self,
        state: State,
        source: Source,
        address: Address,
        width: AccessWidth,
        kind: AccessKind,
    ) {
        let part = if address.width == AddressWidth::W64 {
            RegisterPart::Full64
        } else {
            RegisterPart::Low32
        };
        for parent in address.base.into_iter().chain(address.index) {
            self.register_read(state, source, Register { parent, part });
        }
        if let Some(offset) = state.effective_stack(address) {
            self.stack(state, source, offset, width, kind);
        } else if address
            .base
            .into_iter()
            .chain(address.index)
            .any(|register| {
                register == Gpr::Rsp
                    || state.stack_alias[register as usize] != StackAlias::Unrelated
            })
        {
            let scalar_width = match width {
                AccessWidth::Scalar(width) => Some(width),
                AccessWidth::AddressOnly => Some(Width::W8),
                AccessWidth::Packed(_) => None,
            };
            const MAX_INDEXED_STACK_ACCESSES: usize = 256;
            if self.pending_indexed_stack.len() < MAX_INDEXED_STACK_ACCESSES
                && let Some(width) = scalar_width
                && let Some(calculation) = state.indexed_stack(source.va, address)
                && let Some(rsp) = state.alias(Gpr::Rsp)
            {
                self.pending_indexed_stack.push(PendingStackAccess {
                    source,
                    address,
                    width,
                    kind,
                    rsp,
                    calculation,
                });
            } else {
                self.unresolved_stack_operand = true;
            }
        }
        if let AccessWidth::Scalar(width) = width {
            self.objects.record(
                state.origins,
                source,
                address,
                width,
                kind,
                state.alias(Gpr::Rsp),
            );
        }
    }

    fn location(&mut self, state: State, source: Source, location: Location, kind: AccessKind) {
        match location {
            Location::Register { register } if kind != AccessKind::Write => {
                self.register_read(state, source, register)
            }
            Location::Register { .. } => {}
            Location::Memory { address, width } => {
                self.address(state, source, address, Some(width), kind)
            }
        }
    }

    fn value(&mut self, state: State, source: Source, value: Value) {
        if let Value::Read { location } = value {
            self.location(state, source, location, AccessKind::Read);
        }
    }

    fn scalar_read(
        &mut self,
        state: State,
        source: Source,
        read: ScalarLocation,
        width: ScalarWidth,
    ) {
        let register = match read {
            ScalarLocation::Xmm { register } => register,
            ScalarLocation::Memory { address } => {
                self.address(
                    state,
                    source,
                    address,
                    Some(width.width()),
                    AccessKind::Read,
                );
                return;
            }
        };
        let index = register as usize;
        let aliases = state.xmm_input[index];
        if let Some(input) = aliases[0]
            && (width == ScalarWidth::W32 || aliases[1] == Some(input))
        {
            self.record_scalar_argument(input, source, width, IncomingBits::All);
            return;
        }
        if index >= ARG_REGS.len() && aliases == [None; 2] {
            return;
        }
        let lanes = match width {
            ScalarWidth::W32 => XMM_LOW_32,
            ScalarWidth::W64 => XMM_LOW_64,
        };
        for (position, input) in Xmm::ALL.into_iter().take(ARG_REGS.len()).enumerate() {
            let (mut may, mut must) = if input == register {
                (
                    state.xmm_may_incoming[position],
                    state.xmm_must_incoming[position],
                )
            } else {
                (0, 0)
            };
            for (lane, alias) in aliases.into_iter().enumerate() {
                if let Some(alias) = alias {
                    let bit = 1 << lane;
                    may = (may & !bit) | (u8::from(alias == input) << lane);
                    must = (must & !bit) | (u8::from(alias == input) << lane);
                }
            }
            if may & lanes == 0 {
                continue;
            }
            let must = must & lanes;
            let incoming = if must == lanes {
                IncomingBits::All
            } else if must != 0 {
                IncomingBits::Some
            } else {
                IncomingBits::Possible
            };
            self.record_scalar_argument(input, source, width, incoming);
        }
    }

    fn record_scalar_argument(
        &mut self,
        register: Xmm,
        source: Source,
        width: ScalarWidth,
        incoming: IncomingBits,
    ) {
        let argument = ScalarArgument {
            position: register as u8 + 1,
            register,
            width,
            source,
            incoming,
        };
        if self.scalar_arguments.last() != Some(&argument) {
            self.scalar_arguments.push(argument);
        }
    }

    fn collect(&mut self, state: State, instruction: &Instruction) {
        let source = instruction.source;
        if matches!(instruction.operation, Operation::Call { .. }) {
            self.reserve_stack(state.alias(Gpr::Rsp), WIN64_HOME_BYTES);
        }
        match instruction.operation {
            Operation::LoadXmm { address, .. }
            | Operation::PackedDword {
                source: PackedLocation::Memory { address },
                ..
            } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(16),
                    AccessKind::Read,
                );
            }
            Operation::StoreXmm { address, .. } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(16),
                    AccessKind::Write,
                );
            }
            Operation::LoadVector { address, width, .. } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(width.bytes()),
                    AccessKind::Read,
                );
            }
            Operation::AvxPackedArithmetic {
                source: PackedLocation::Memory { address },
                width,
                ..
            }
            | Operation::AvxPackedSqrt {
                source: PackedLocation::Memory { address },
                width,
                ..
            }
            | Operation::FusedMultiplyAdd {
                third: PackedLocation::Memory { address },
                vector_width: Some(width),
                ..
            }
            | Operation::FloatMaskCompare {
                rhs: PackedLocation::Memory { address },
                vector_width: Some(width),
                ..
            }
            | Operation::EstimateFloat {
                source: PackedLocation::Memory { address },
                vector_width: Some(width),
                ..
            } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(width.bytes()),
                    AccessKind::Read,
                );
            }
            Operation::PackedConvert {
                source: PackedLocation::Memory { address },
                conversion,
                lanes,
                vex,
                ..
            } => {
                if let Some((input_bytes, _)) = conversion.byte_widths(lanes, vex) {
                    self.memory_access(
                        state,
                        source,
                        address,
                        AccessWidth::Packed(input_bytes),
                        AccessKind::Read,
                    );
                }
            }
            Operation::EvexPackedUnsigned {
                source: PackedLocation::Memory { address },
                conversion,
                lanes,
                broadcast,
                ..
            } => {
                let input = match conversion {
                    PackedUnsignedConversion::ToFloat { input, .. }
                    | PackedUnsignedConversion::ToUnsigned { input, .. } => input,
                };
                if broadcast {
                    self.address(
                        state,
                        source,
                        address,
                        Some(input.width()),
                        AccessKind::Read,
                    );
                } else {
                    self.memory_access(
                        state,
                        source,
                        address,
                        AccessWidth::Packed(input.bytes().saturating_mul(lanes)),
                        AccessKind::Read,
                    );
                }
            }
            Operation::PackedHalfInteger {
                source: PackedLocation::Memory { address },
                conversion,
                lanes,
                broadcast,
                ..
            } => {
                let input = conversion.widths().0;
                if broadcast {
                    self.address(state, source, address, Some(input), AccessKind::Read);
                } else {
                    self.memory_access(
                        state,
                        source,
                        address,
                        AccessWidth::Packed(((input.bits() / 8) as u8).saturating_mul(lanes)),
                        AccessKind::Read,
                    );
                }
            }
            Operation::EvexFusedMultiplyAdd {
                third: PackedLocation::Memory { address },
                element_width,
                lanes,
                broadcast,
                mask,
                ..
            } if lanes != 1 || mask.is_some() => {
                if broadcast || lanes == 1 {
                    self.address(
                        state,
                        source,
                        address,
                        Some(element_width.width()),
                        AccessKind::Read,
                    );
                } else {
                    self.memory_access(
                        state,
                        source,
                        address,
                        AccessWidth::Packed(element_width.bytes().saturating_mul(lanes)),
                        AccessKind::Read,
                    );
                }
            }
            Operation::WidenF16 {
                source: PackedLocation::Memory { address },
                width,
                ..
            } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(width.bytes() / 2),
                    AccessKind::Read,
                );
            }
            Operation::NarrowF16 {
                destination: PackedLocation::Memory { address },
                width,
                ..
            } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(width.bytes() / 2),
                    AccessKind::Write,
                );
            }
            Operation::StoreVector { address, width, .. } => {
                self.memory_access(
                    state,
                    source,
                    address,
                    AccessWidth::Packed(width.bytes()),
                    AccessKind::Write,
                );
            }
            Operation::ScalarMove {
                destination,
                source: read,
                width,
            } => {
                self.scalar_read(state, source, read, width);
                if let ScalarLocation::Memory { address } = destination {
                    self.address(
                        state,
                        source,
                        address,
                        Some(width.width()),
                        AccessKind::Write,
                    );
                }
            }
            Operation::MergeAvxScalar {
                source: read,
                width,
                ..
            } => {
                self.scalar_read(state, source, ScalarLocation::Xmm { register: read }, width);
            }
            Operation::FusedMultiplyAdd {
                destination,
                second,
                third,
                element_width,
                vector_width: None,
                ..
            }
            | Operation::EvexFusedMultiplyAdd {
                destination,
                second,
                third,
                element_width,
                lanes: 1,
                mask: None,
                ..
            } => {
                let destination = ScalarLocation::Xmm {
                    register: destination,
                };
                let second = ScalarLocation::Xmm { register: second };
                let third = third.scalar();
                self.scalar_read(state, source, destination, element_width);
                if second != destination {
                    self.scalar_read(state, source, second, element_width);
                }
                if third != destination && third != second {
                    self.scalar_read(state, source, third, element_width);
                }
            }
            Operation::FloatMaskCompare {
                lhs,
                rhs,
                element_width,
                vector_width: None,
                ..
            } => {
                let left = ScalarLocation::Xmm { register: lhs };
                let right = rhs.scalar();
                self.scalar_read(state, source, left, element_width);
                if left != right {
                    self.scalar_read(state, source, right, element_width);
                }
            }
            Operation::LoadAvxScalar { address, width, .. } => {
                self.address(
                    state,
                    source,
                    address,
                    Some(width.width()),
                    AccessKind::Read,
                );
            }
            Operation::ScalarArithmetic {
                destination,
                source: read,
                width,
                ..
            }
            | Operation::AvxScalarArithmetic {
                left: destination,
                source: read,
                width,
                ..
            }
            | Operation::ScalarCompare {
                left: destination,
                right: read,
                width,
                ..
            } => {
                let left = ScalarLocation::Xmm {
                    register: destination,
                };
                self.scalar_read(state, source, left, width);
                if read != left {
                    self.scalar_read(state, source, read, width);
                }
            }
            Operation::SetCondition { destination, .. } => {
                self.location(state, source, destination, AccessKind::Write);
            }
            Operation::SignedToScalar { source: read, .. }
            | Operation::UnsignedToScalar { source: read, .. }
            | Operation::IntegerToHalf { source: read, .. }
            | Operation::BitsToXmm { source: read, .. } => {
                self.location(state, source, read, AccessKind::Read);
            }
            Operation::XmmToBits { destination, .. } => {
                self.location(state, source, destination, AccessKind::Write);
            }
            Operation::HalfToInteger {
                source: ScalarLocation::Memory { address },
                ..
            } => self.address(state, source, address, Some(Width::W16), AccessKind::Read),
            Operation::MoveMask {
                destination,
                source: read,
                width,
            } => {
                match read {
                    MaskLocation::Gpr { register } => {
                        let part = match width {
                            Width::W8 => RegisterPart::Low8,
                            Width::W16 => RegisterPart::Low16,
                            Width::W32 => RegisterPart::Low32,
                            Width::W64 => RegisterPart::Full64,
                        };
                        self.register_read(state, source, Register { part, ..register });
                    }
                    MaskLocation::Memory { address } => {
                        self.address(state, source, address, Some(width), AccessKind::Read);
                    }
                    MaskLocation::Register { .. } => {}
                }
                if let MaskLocation::Memory { address } = destination {
                    self.address(state, source, address, Some(width), AccessKind::Write);
                }
            }
            Operation::EstimateFloat {
                source: read,
                vector_width: None,
                ..
            } => {
                self.scalar_read(state, source, read.scalar(), ScalarWidth::W32);
            }
            Operation::ScalarSqrt {
                source: read,
                width,
                ..
            }
            | Operation::AvxScalarSqrt {
                source: read,
                width,
                ..
            }
            | Operation::ScalarToSigned {
                source: read,
                width,
                ..
            }
            | Operation::ScalarToUnsigned {
                source: read,
                width,
                ..
            }
            | Operation::ConvertScalar {
                source: read,
                from: width,
                ..
            } => {
                self.scalar_read(state, source, read, width);
            }
            Operation::LoadMxcsr { address } => {
                self.address(state, source, address, Some(Width::W32), AccessKind::Read);
            }
            Operation::StoreMxcsr { address } => {
                self.address(state, source, address, Some(Width::W32), AccessKind::Write);
            }
            Operation::Move {
                destination,
                source: read,
                ..
            } => {
                self.value(state, source, read);
                self.location(state, source, destination, AccessKind::Write);
            }
            Operation::Address { address, .. } => {
                self.address(state, source, address, None, AccessKind::Address)
            }
            Operation::Update {
                destination,
                operator,
                source: read,
                ..
            } => {
                // XOR or SUB of a register with itself does not depend on its entry bits.
                if !matches!(operator, Alu::Xor | Alu::Subtract)
                    || !same_register(destination, read)
                {
                    self.location(state, source, destination, AccessKind::ReadWrite);
                    self.value(state, source, read);
                }
            }
            Operation::Compare {
                left,
                operator,
                right,
                ..
            } => {
                if operator != Alu::Subtract
                    || !matches!(left, Value::Read { location } if same_register(location, right))
                {
                    self.value(state, source, left);
                    self.value(state, source, right);
                }
            }
            Operation::Multiply { left, right, .. } => {
                self.value(state, source, left);
                self.value(state, source, right);
            }
            Operation::WideMultiply { factor, .. } => {
                self.register_read(state, source, accumulator_halves(factor.width()).0);
                self.location(state, source, factor, AccessKind::Read);
            }
            Operation::ConditionalMove {
                destination,
                source: read,
                ..
            } => {
                self.register_read(state, source, destination);
                self.location(state, source, read, AccessKind::Read);
            }
            Operation::SignExtendDividend { width } => {
                self.register_read(state, source, accumulator_halves(width).0);
            }
            Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
                let (low, high) = accumulator_halves(divisor.width());
                self.register_read(state, source, low);
                self.register_read(state, source, high);
                self.location(state, source, divisor, AccessKind::Read);
            }
            Operation::BitTest {
                base: destination,
                bit,
            }
            | Operation::BitComplement { destination, bit }
            | Operation::BitReset { destination, bit }
            | Operation::BitSet { destination, bit } => {
                self.register_read(state, source, destination);
                self.value(state, source, bit);
            }
            Operation::BitScanForward { source: read, .. }
            | Operation::BitScanReverse { source: read, .. }
            | Operation::FlaglessRotateRight { source: read, .. } => {
                self.location(state, source, read, AccessKind::Read);
            }
            Operation::BitNot { destination, .. } => self.register_read(state, source, destination),
            Operation::Shift {
                destination, count, ..
            }
            | Operation::CarryRotate {
                destination, count, ..
            } => {
                if count == ShiftCount::Cl {
                    self.register_read(state, source, ShiftCount::REGISTER);
                }
                self.location(state, source, destination, AccessKind::ReadWrite)
            }
            Operation::FlaglessShift {
                source: operand,
                count,
                ..
            } => {
                self.register_read(state, source, count);
                self.location(state, source, operand, AccessKind::Read);
            }
            Operation::DoubleShift {
                destination,
                source: operand,
                count,
                ..
            } => {
                if count != ShiftCount::Immediate(0) {
                    self.register_read(state, source, operand);
                }
                if count == ShiftCount::Cl {
                    self.register_read(state, source, ShiftCount::REGISTER);
                }
                self.location(state, source, destination, AccessKind::ReadWrite);
            }
            Operation::Negate { destination } => {
                self.location(state, source, destination, AccessKind::ReadWrite)
            }
            Operation::CarryArithmetic {
                destination,
                operator,
                source: operand,
            } => {
                if !operator.operands_cancel(destination, operand) {
                    self.location(state, source, destination, AccessKind::ReadWrite);
                    self.value(state, source, operand);
                }
            }
            Operation::Push { source: register } => {
                self.register_read(state, source, register);
                let slot = state
                    .alias(Gpr::Rsp)
                    .and_then(|offset| offset.checked_sub(8));
                self.reserve_stack(slot, 8);
                if let Some(rsp) = slot {
                    self.stack(
                        state.after(instruction, None, None, false, false),
                        source,
                        rsp,
                        AccessWidth::Scalar(Width::W64),
                        AccessKind::Write,
                    );
                }
            }
            Operation::Pop { .. } | Operation::Return { .. } => {
                if matches!(instruction.operation, Operation::Return { .. }) {
                    self.scalar_returns |= state.xmm0_writes;
                }
                if let Some(rsp) = state.alias(Gpr::Rsp) {
                    self.stack(
                        state,
                        source,
                        rsp,
                        AccessWidth::Scalar(Width::W64),
                        AccessKind::Read,
                    );
                }
            }
            Operation::Call {
                target: Target::Indirect { location },
                ..
            }
            | Operation::Jump {
                target: Target::Indirect { location },
            } => self.location(state, source, location, AccessKind::Read),
            Operation::RepeatByte { operator } => {
                self.register_read(state, source, RepeatByteOperator::COUNT);
                self.register_read(state, source, RepeatByteOperator::DESTINATION);
                self.register_read(state, source, operator.source());
                // The repeated write range is not a fixed frame access.
                self.uncertain_stack = true;
            }
            Operation::Unknown { .. } => self.uncertain_stack = true,
            _ => {}
        }
    }
}

fn same_register(destination: Location, source: Value) -> bool {
    matches!(destination, Location::Register { .. })
        && source
            == (Value::Read {
                location: destination,
            })
}

/// Model a file-backed compiler stack probe for frame recovery. The selected
/// IR and its call remain the source for native analysis and replay.
pub(crate) fn recover_file_backed(
    function: &Function,
    metadata: Result<Option<unwind::Info>, unwind::Error>,
    raw: &[u8],
    pe: &crate::pe::PeInfo,
    cancel: Cancellation<'_>,
) -> Result<(Analysis, Vec<StackState>), Cancelled> {
    let probe = match &metadata {
        Ok(Some(info)) => stack_probe::verify(function, info, raw, pe, cancel)?,
        _ => None,
    };
    let Some((probe, view)) = probe.and_then(|proof| Some((proof, proof.frame_view(function)?)))
    else {
        return recover(function, metadata, cancel);
    };
    let (mut analysis, states) = recover(&view, metadata, cancel)?;
    analysis.stack_probe = Some(probe);
    Ok((analysis, states))
}

pub(crate) fn recover(
    function: &Function,
    metadata: Result<Option<unwind::Info>, unwind::Error>,
    cancel: Cancellation<'_>,
) -> Result<(Analysis, Vec<StackState>), Cancelled> {
    cancel.check()?;
    let flow = follow(function, State::entry(), |_| None, None, None, cancel)?;
    let (unwind, saves) = match metadata {
        Ok(Some(info)) => match compare_prologue(function, &info) {
            Ok(saves) => (UnwindReport::Matched { info }, saves),
            Err(PrologueError::Incomplete(reason)) => (
                UnwindReport::Incomplete { info, reason },
                PrologueSaves::default(),
            ),
            Err(PrologueError::Conflict(reason)) => (
                UnwindReport::Conflict { info, reason },
                PrologueSaves::default(),
            ),
        },
        Ok(None) => (UnwindReport::NoRecord, PrologueSaves::default()),
        Err(error) => (
            UnwindReport::Unavailable {
                reason: error.to_string(),
            },
            PrologueSaves::default(),
        ),
    };
    let frame_register = unwind.stack_base_register();
    let mut evidence = Evidence::default();
    let mut stack_states = Vec::with_capacity(function.instructions.len());
    for (state, instruction) in flow.before.iter().copied().zip(&function.instructions) {
        cancel.check()?;
        let stack = if let Some(state) = state {
            evidence.collect(state, instruction);
            let opaque_write = match instruction.operation {
                Operation::Move { destination, .. }
                | Operation::Update { destination, .. }
                | Operation::CarryArithmetic { destination, .. }
                | Operation::Shift { destination, .. }
                | Operation::DoubleShift { destination, .. }
                | Operation::CarryRotate { destination, .. }
                | Operation::SetCondition { destination, .. } => {
                    matches!(destination, Location::Memory { address, .. }
                        if state.effective_stack(address).is_none())
                }
                Operation::ScalarMove {
                    destination: ScalarLocation::Memory { address },
                    ..
                }
                | Operation::StoreXmm { address, .. }
                | Operation::StoreVector { address, .. }
                | Operation::NarrowF16 {
                    destination: PackedLocation::Memory { address },
                    ..
                }
                | Operation::MoveMask {
                    destination: MaskLocation::Memory { address },
                    ..
                }
                | Operation::StoreMxcsr { address } => state.effective_stack(address).is_none(),
                Operation::RepeatByte { .. } => true,
                _ => false,
            };
            StackState {
                rsp: state.alias(Gpr::Rsp),
                frame_base: state.alias(frame_register),
                opaque_write,
            }
        } else {
            StackState::default()
        };
        stack_states.push(stack);
    }
    let mut warnings = Vec::new();
    if flow.missing_edge {
        warnings.push("Frame analysis stopped one or more paths at an unsupported instruction or unavailable edge.".into());
    }
    if flow.budget_exhausted {
        warnings.push(
            "Frame dataflow reached its iteration budget; observed uses are provisional.".into(),
        );
        for use_ in evidence.register_uses.iter_mut().flatten() {
            use_.incoming = IncomingBits::Possible;
        }
        for use_ in &mut evidence.scalar_arguments {
            use_.incoming = IncomingBits::Possible;
        }
        for slot in evidence.slots.values_mut() {
            slot.region = StackRegion::Unclassified;
        }
    }
    let indexed_stack_accesses = if flow.missing_edge || flow.budget_exhausted {
        evidence.unresolved_stack_operand |= !evidence.pending_indexed_stack.is_empty();
        Vec::new()
    } else {
        evidence.prove_indexed_stack(function, &stack_states, cancel)?
    };
    if evidence.unresolved_stack_operand {
        warnings.push("Some stack-related addresses could not be normalized to entry RSP.".into());
    }
    for &offset in saves.vector.keys() {
        evidence.reserve_stack(Some(offset), 16);
    }
    for (offset, register) in saves.integer {
        evidence.reserve_stack(Some(offset), 8);
        if let Some(slot) = evidence.slots.get_mut(&(offset, 64)) {
            slot.region = StackRegion::SavedRegister { register };
        }
    }
    let arguments = evidence
        .register_uses
        .into_iter()
        .enumerate()
        .filter_map(|(index, uses)| {
            (!uses.is_empty()).then_some(RegisterArgument {
                position: index as u8 + 1,
                register: ARG_REGS[index],
                uses,
            })
        })
        .collect();
    let mut layouts = if flow.missing_edge || flow.budget_exhausted {
        aggregate::Layouts::default()
    } else {
        let local_frame_proven = !evidence.uncertain_stack
            && matches!(
                unwind,
                UnwindReport::Matched { .. } | UnwindReport::NoRecord
            );
        evidence.objects.layouts(
            |va| {
                let index = function
                    .instructions
                    .binary_search_by_key(&va, |instruction| instruction.source.va)
                    .ok()?;
                Some(function.instructions[index].source)
            },
            local_frame_proven.then_some(&evidence.reserved_stack),
        )
    };
    let partial = flow.missing_edge || flow.budget_exhausted || evidence.unresolved_stack_operand;
    if !partial && !layouts.indexed.is_empty() {
        argument_bounds::recover(function, &flow.before, &mut layouts.indexed, cancel)?;
    }
    let scalar_result = (!partial)
        .then(|| scalar_result_width(evidence.scalar_returns))
        .flatten();
    let analysis = Analysis {
        arguments,
        scalar_arguments: evidence.scalar_arguments,
        scalar_result,
        call_sites: Vec::new(),
        duplicated_scalar_arguments: Vec::new(),
        call_functions: Vec::new(),
        argument_layouts: layouts.arguments,
        pointer_layouts: layouts.pointers,
        indexed_arguments: layouts.indexed,
        stack_layouts: layouts.stack,
        stack_slots: evidence.slots.into_values().collect(),
        indexed_stack_accesses,
        unwind,
        stack_probe: None,
        partial,
        warnings,
    };
    Ok((analysis, stack_states))
}

enum PrologueError {
    Incomplete(String),
    Conflict(String),
}

#[derive(Default)]
struct PrologueSaves {
    integer: BTreeMap<i64, Gpr>,
    vector: BTreeMap<i64, u8>,
}

type PrologueTrace<'a> = BTreeMap<u8, (&'a Instruction, State, State)>;

fn integer_save(operation: &Operation) -> Option<(Address, Gpr)> {
    let Operation::Move {
        destination:
            Location::Memory {
                address,
                width: Width::W64,
            },
        source:
            Value::Read {
                location:
                    Location::Register {
                        register:
                            Register {
                                parent,
                                part: RegisterPart::Full64,
                            },
                    },
            },
        extend: Extend::None,
    } = *operation
    else {
        return None;
    };
    Some((address, parent))
}

/// Some MSVC prologues record their initial home-space spills at the last
/// allocation boundary. At earlier PCs the saved registers still contain their
/// entry values. Once that boundary is reached, the distinct spills are intact.
fn grouped_entry_saves(
    info: &unwind::Info,
    trace: &PrologueTrace<'_>,
    final_rsp: i64,
) -> Option<BTreeMap<i64, Gpr>> {
    use unwind::Operation as U;

    let marker = info.prologue_size;
    let (pushes, group) = info.actions.split_at(
        info.actions
            .partition_point(|action| action.end_offset < marker),
    );
    let (allocation, delayed_saves) = group.split_first()?;
    let U::Allocate { bytes } = allocation.operation else {
        return None;
    };
    if info.frame.is_some()
        || allocation.end_offset != marker
        || delayed_saves.is_empty()
        || immediate_rsp_adjustment(&trace.get(&marker)?.0.operation) != Some(-i64::from(bytes))
    {
        return None;
    }

    let mut saves = BTreeMap::new();
    let mut pushes = pushes.iter();
    let mut registers = 0u16;
    for (&end_offset, &(instruction, before, after)) in trace.range(..marker) {
        let (slot, register) = match instruction.operation {
            Operation::Nop => continue,
            Operation::Push { source } if source.part == RegisterPart::Full64 => {
                let action = pushes.next()?;
                let U::Push { register } = action.operation else {
                    return None;
                };
                if action.end_offset != end_offset
                    || ENCODED_REGS[register as usize] != source.parent
                {
                    return None;
                }
                let slot = after.alias(Gpr::Rsp)?;
                if before.alias(Gpr::Rsp)?.checked_sub(8)? != slot {
                    return None;
                }
                (slot, source.parent)
            }
            _ => {
                let (address, register) = integer_save(&instruction.operation)?;
                let slot = address.displacement as i64;
                if before.alias(Gpr::Rsp) != Some(0)
                    || address.base != Some(Gpr::Rsp)
                    || address.index.is_some()
                    || address.width != AddressWidth::W64
                    || !(8..=WIN64_HOME_BYTES).contains(&slot)
                    || slot % 8 != 0
                {
                    return None;
                }
                (slot, register)
            }
        };
        let bit = 1u16 << register as u8;
        if register == Gpr::Rsp || registers & bit != 0 || saves.insert(slot, register).is_some() {
            return None;
        }
        registers |= bit;
    }
    let mut home_saves = saves.split_off(&8);
    if pushes.next().is_some() || home_saves.len() != delayed_saves.len() {
        return None;
    }
    for action in delayed_saves {
        let U::SaveInteger {
            register,
            frame_offset,
        } = action.operation
        else {
            return None;
        };
        let slot = final_rsp.checked_add(i64::from(frame_offset))?;
        let register = ENCODED_REGS[register as usize];
        if action.end_offset != marker || home_saves.remove(&slot) != Some(register) {
            return None;
        }
        saves.insert(slot, register);
    }
    Some(saves)
}

fn compare_prologue(
    function: &Function,
    info: &unwind::Info,
) -> Result<PrologueSaves, PrologueError> {
    use unwind::Operation as U;

    let incomplete = || {
        PrologueError::Incomplete(
            "The full unwind prologue could not be followed in the decoded integer IR.".into(),
        )
    };
    let conflict = |offset, reason| {
        PrologueError::Conflict(format!(
            "Unwind and decoded prologue disagree at offset {offset:#x}: {reason}."
        ))
    };
    if info
        .actions
        .iter()
        .any(|action| matches!(action.operation, U::MachineFrame { .. }))
    {
        return Err(PrologueError::Incomplete(
            "The IR cannot verify machine frames.".into(),
        ));
    }

    let mut state = State::entry();
    let mut cursor = function.entry_va;
    let end = cursor
        .checked_add(u64::from(info.prologue_size))
        .ok_or_else(incomplete)?;
    let mut trace = BTreeMap::new();
    let start = function
        .instructions
        .partition_point(|instruction| instruction.source.va < cursor);
    for instruction in &function.instructions[start..] {
        if cursor == end {
            break;
        }
        if instruction.source.va != cursor
            || matches!(
                &instruction.operation,
                Operation::Unknown { .. }
                    | Operation::Jump { .. }
                    | Operation::Branch { .. }
                    | Operation::Return { .. }
                    | Operation::Call { .. }
            )
        {
            return Err(incomplete());
        }
        cursor = instruction.source.next_va().ok_or_else(incomplete)?;
        if cursor > end {
            return Err(conflict(
                info.prologue_size,
                "prologue end falls inside an instruction",
            ));
        }
        let offset = (cursor - function.entry_va) as u8;
        let after = state.after(instruction, None, None, false, false);
        trace.insert(offset, (instruction, state, after));
        state = after;
    }
    if cursor != end {
        return Err(incomplete());
    }

    let frame_depth: i64 = info
        .actions
        .iter()
        .map(|action| match action.operation {
            U::Push { .. } => 8,
            U::Allocate { bytes } => i64::from(bytes),
            _ => 0,
        })
        .sum();
    let decoded_rsp = state.alias(Gpr::Rsp).ok_or_else(incomplete)?;
    if decoded_rsp != -frame_depth {
        return Err(conflict(info.prologue_size, "different fixed stack size"));
    }
    for (&offset, &(_, before, after)) in &trace {
        if before.alias(Gpr::Rsp) != after.alias(Gpr::Rsp)
            && !info.actions.iter().any(|action| {
                action.end_offset == offset
                    && matches!(action.operation, U::Push { .. } | U::Allocate { .. })
            })
        {
            return Err(conflict(
                offset,
                "stack adjustment absent from unwind codes",
            ));
        }
    }
    if let Some(integer) = grouped_entry_saves(info, &trace, decoded_rsp) {
        return Ok(PrologueSaves {
            integer,
            ..PrologueSaves::default()
        });
    }

    let mut fixed_base = if info.frame.is_none() {
        Some(decoded_rsp)
    } else {
        None
    };
    let mut saves = PrologueSaves::default();
    let mut saved_vectors = 0u16;
    for action in &info.actions {
        let offset = action.end_offset;
        let Some(&(instruction, before, after)) = trace.get(&offset) else {
            return Err(conflict(
                offset,
                "unwind action does not end on a decoded instruction boundary",
            ));
        };
        let prior_rsp = before.alias(Gpr::Rsp).ok_or_else(incomplete)?;
        let current_rsp = after.alias(Gpr::Rsp).ok_or_else(incomplete)?;
        let saved = match action.operation {
            U::Push { register } => {
                let register = ENCODED_REGS[register as usize];
                if !matches!(instruction.operation, Operation::Push { source } if source.parent == register)
                    || prior_rsp.checked_sub(8) != Some(current_rsp)
                {
                    return Err(conflict(offset, "different pushed register"));
                }
                Some((current_rsp, register))
            }
            U::Allocate { bytes } => {
                if prior_rsp.checked_sub(i64::from(bytes)) != Some(current_rsp) {
                    return Err(conflict(offset, "different stack allocation"));
                }
                None
            }
            U::SetFrame => {
                let frame = info
                    .frame
                    .expect("the unwind parser requires SET_FPREG and frame metadata to agree");
                let register = ENCODED_REGS[frame.register as usize];
                let written = match instruction.operation {
                    Operation::Address { destination, .. }
                    | Operation::Move {
                        destination:
                            Location::Register {
                                register: destination,
                            },
                        ..
                    } => Some(destination.parent),
                    _ => None,
                };
                if written != Some(register)
                    || prior_rsp != current_rsp
                    || prior_rsp.checked_add(i64::from(frame.offset_from_rsp))
                        != after.alias(register)
                {
                    return Err(conflict(offset, "different frame register or frame offset"));
                }
                fixed_base = Some(prior_rsp);
                None
            }
            U::SaveInteger {
                register,
                frame_offset,
            } => {
                let register = ENCODED_REGS[register as usize];
                let Some(expected) =
                    fixed_base.and_then(|base| base.checked_add(i64::from(frame_offset)))
                else {
                    return Err(conflict(offset, "save precedes frame establishment"));
                };
                if !integer_save(&instruction.operation).is_some_and(|(address, source)| {
                    source == register && before.effective_stack(address) == Some(expected)
                }) {
                    return Err(conflict(offset, "different saved register or slot"));
                }
                Some((expected, register))
            }
            U::SaveVector {
                register,
                frame_offset,
            } => {
                let Some(expected) =
                    fixed_base.and_then(|base| base.checked_add(i64::from(frame_offset)))
                else {
                    return Err(conflict(offset, "vector save precedes frame establishment"));
                };
                let (Operation::StoreXmm {
                    source, address, ..
                }
                | Operation::StoreVector {
                    source,
                    address,
                    width: VectorWidth::W128,
                    ..
                }) = instruction.operation
                else {
                    return Err(conflict(offset, "vector save is not a 128-bit store"));
                };
                if !(6..16).contains(&register)
                    || source as u8 != register
                    || before.effective_stack(address) != Some(expected)
                    || prior_rsp != current_rsp
                    || expected < prior_rsp
                    || expected > -16
                    || expected.rem_euclid(16) != 8
                {
                    return Err(conflict(offset, "different vector register or save slot"));
                }
                let bit = 1 << register;
                if saved_vectors & bit != 0
                    || saves.vector.keys().any(|slot| slot.abs_diff(expected) < 16)
                {
                    return Err(conflict(offset, "overlapping or repeated vector save"));
                }
                saved_vectors |= bit;
                saves.vector.insert(expected, register);
                None
            }
            U::MachineFrame { .. } => return Err(incomplete()),
        };
        if let Some((slot, register)) = saved
            && saves
                .integer
                .insert(slot, register)
                .is_some_and(|previous| previous != register)
        {
            return Err(conflict(offset, "one slot claims multiple saved registers"));
        }
    }
    for &slot in saves.vector.keys() {
        if saves
            .integer
            .keys()
            .any(|&other| other < slot + 16 && other + 8 > slot)
        {
            return Err(conflict(
                info.prologue_size,
                "integer and vector save slots overlap",
            ));
        }
    }
    Ok(saves)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lift_bytes(bytes: &[u8]) -> Function {
        let entry = 0x1400_01000;
        let decoded = crate::disasm::disassemble_linear(bytes, entry, 64);
        lift_function(None, entry, &decoded, Vec::new(), Cancellation::NEVER).unwrap()
    }

    fn recover_bytes(bytes: &[u8]) -> Analysis {
        let function = lift_bytes(bytes);
        recover(&function, Ok(None), Cancellation::NEVER).unwrap().0
    }

    #[test]
    fn guarded_ranges_follow_transitive_bounds_through_a_returning_call() {
        let mut bytes = [
            0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8],rcx
            0x48, 0x83, 0xec, 0x38, // sub rsp,38h
            0x4c, 0x3b, 0xc2, // cmp r8,rdx
            0x73, 0x1e, // jae exit
            0x4d, 0x3b, 0xc8, // cmp r9,r8
            0x73, 0x19, // jae exit
            0x4c, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+28h],r9
            0xe8, 0, 1, 0, 0, // call helper
            0x48, 0x8b, 0x44, 0x24, 0x28, // mov rax,[rsp+28h]
            0x48, 0x8b, 0x4c, 0x24, 0x40, // mov rcx,[rsp+40h]
            0x48, 0x03, 0xc8, // add rcx,rax
            0x8a, 0x01, // mov al,[rcx]
            0x48, 0x83, 0xc4, 0x38, // exit: add rsp,38h
            0xc3, // ret
        ];
        let admits_read = |bytes: &[u8], boundary| {
            let function = lift_bytes(bytes);
            let layout = flow::Layout::new(&function, Cancellation::NEVER).unwrap();
            let call_boundary = |va| {
                if va == function.entry_va + 0x18 {
                    boundary
                } else {
                    None
                }
            };
            let preserves_spills = |va| call_boundary(va).is_some();
            c_argument_accesses(
                &function,
                &|_| None,
                Some(&layout),
                false,
                Some(&preserves_spills),
                &call_boundary,
                Cancellation::NEVER,
            )
            .unwrap()
            .iter()
            .any(|field| {
                field.source.va == function.entry_va + 0x2a
                    && field.kind == AccessKind::Read
                    && field.width == Width::W8
            })
        };
        assert!(admits_read(&bytes, Some(-24)));
        assert!(admits_read(&bytes, Some(-16)));
        assert!(!admits_read(&bytes, Some(-8)));
        assert!(!admits_read(&bytes, None));
        bytes[0x11] = 0x7d; // jge exit, which proves no unsigned upper bound
        assert!(!admits_read(&bytes, Some(-24)));
    }

    #[test]
    fn rbp_address_operands_follow_reaching_frame_provenance() {
        let scalar = [
            0x55, // push rbp
            0xbd, 7, 0, 0, 0, // mov ebp,7
            0x48, 0x8d, 0x04, 0x29, // lea rax,[rcx+rbp]
            0x5d, 0xc3, // pop rbp; ret
        ];
        assert!(!recover_bytes(&scalar).partial);

        let exact = [
            0x55, // push rbp
            0x48, 0x8b, 0xec, // mov rbp,rsp
            0x48, 0x8b, 0x45, 0x00, // mov rax,[rbp]
            0x5d, 0xc3, // pop rbp; ret
        ];
        let frame = recover_bytes(&exact);
        assert!(!frame.partial);
        assert!(frame.stack_slots.iter().any(|slot| {
            slot.entry_offset == -8
                && slot.accesses.iter().any(|access| {
                    access.kind == AccessKind::Read && access.source.va == 0x1400_01004
                })
        }));

        let lea = [0x48, 0x8d, 0x04, 0x29, 0xc3]; // lea rax,[rcx+rbp]; ret
        for prefix in [
            &[][..],                                  // Incoming RBP.
            &[0x48, 0x8b, 0x29],                      // mov rbp,[rcx]
            &[0x55, 0xbd, 7, 0, 0, 0, 0x5d],          // Pop restores unknown RBP.
            &[0x85, 0xc9, 0x74, 5, 0xbd, 7, 0, 0, 0], // Only one path writes EBP.
        ] {
            assert!(
                recover_bytes(&[prefix, &lea].concat()).partial,
                "{prefix:x?}"
            );
        }
        let copied = [
            0x48, 0x8b, 0xd5, // mov rdx,rbp
            0x48, 0x8d, 0x04, 0x11, // lea rax,[rcx+rdx]
            0xc3, // ret
        ];
        assert!(recover_bytes(&copied).partial);
    }

    #[test]
    fn allocation_marker_can_group_intact_entry_home_saves() {
        use unwind::Operation as U;

        let code = [
            0x48, 0x89, 0x5c, 0x24, 8, // mov [rsp+8], rbx
            0x48, 0x89, 0x74, 0x24, 16, // mov [rsp+16], rsi
            0x0f, 0x1f, 0x00, // nop
            0x57, // push rdi
            0x48, 0x83, 0xec, 64, // sub rsp, 64
            0x48, 0x8b, 0x5c, 0x24, 80, // mov rbx, [rsp+80]
            0x48, 0x8b, 0x74, 0x24, 88, // mov rsi, [rsp+88]
            0x48, 0x83, 0xc4, 64, // add rsp, 64
            0x5f, 0xc3, // pop rdi; ret
        ];
        let action = |end_offset, operation| unwind::Action {
            end_offset,
            operation,
        };
        let info = unwind::Info {
            range: crate::pe::X64FunctionRange {
                start_rva: 0x1000,
                end_rva: 0x1000 + code.len() as u32,
            },
            unwind_rva: 0x3000,
            prologue_size: 18,
            frame: None,
            handler_rva: None,
            handler_data_rva: None,
            handler_flags: 0,
            actions: vec![
                action(14, U::Push { register: 7 }),
                action(18, U::Allocate { bytes: 64 }),
                action(
                    18,
                    U::SaveInteger {
                        register: 3,
                        frame_offset: 80,
                    },
                ),
                action(
                    18,
                    U::SaveInteger {
                        register: 6,
                        frame_offset: 88,
                    },
                ),
            ],
            epilogs: Vec::new(),
        };
        let check = |code: &[u8], info| {
            recover(&lift_bytes(code), Ok(Some(info)), Cancellation::NEVER)
                .unwrap()
                .0
        };
        let positive = check(&code, info.clone());
        assert!(
            matches!(positive.unwind, UnwindReport::Matched { .. }),
            "{:?}",
            positive.unwind
        );
        let saves: Vec<_> = positive
            .stack_slots
            .iter()
            .filter_map(|slot| {
                let StackRegion::SavedRegister { register } = slot.region else {
                    return None;
                };
                Some((slot.entry_offset, register))
            })
            .collect();
        assert_eq!(saves, [(-8, Gpr::Rdi), (8, Gpr::Rbx), (16, Gpr::Rsi)]);

        let mut exact = info.clone();
        exact.actions[2].end_offset = 5;
        exact.actions[3].end_offset = 10;
        exact.actions.rotate_left(2);
        assert!(matches!(
            check(&code, exact).unwind,
            UnwindReport::Matched { .. }
        ));

        for (at, byte) in [(0, 0x40), (2, 0x6c), (9, 12), (9, 8), (13, 0x56)] {
            let mut bad = code;
            bad[at] = byte;
            assert!(
                matches!(
                    check(&bad, info.clone()).unwind,
                    UnwindReport::Conflict { .. }
                ),
                "{bad:x?}"
            );
        }
        let mut clobber = code;
        clobber[10..13].copy_from_slice(&[0x48, 0x89, 0xc3]); // mov rbx, rax
        assert!(matches!(
            check(&clobber, info.clone()).unwind,
            UnwindReport::Conflict { .. }
        ));
        let mut misplaced = info.clone();
        misplaced.actions[2].end_offset = 17;
        misplaced.actions.swap(1, 2);
        assert!(matches!(
            check(&code, misplaced).unwind,
            UnwindReport::Conflict { .. }
        ));
        let mut far = info.clone();
        far.actions[2] = action(
            18,
            U::SaveInteger {
                register: 3,
                frame_offset: 0x8000_0050,
            },
        );
        assert!(matches!(
            check(&code, far).unwind,
            UnwindReport::Conflict { .. }
        ));
        let mut rsp_store = code;
        rsp_store[2] = 0x64; // mov [rsp+8], rsp
        let mut rsp_save_info = info.clone();
        rsp_save_info.actions[2] = action(
            18,
            U::SaveInteger {
                register: 4,
                frame_offset: 80,
            },
        );
        assert!(matches!(
            check(&rsp_store, rsp_save_info).unwind,
            UnwindReport::Conflict { .. }
        ));
        let mut rsp_push = code;
        rsp_push[13] = 0x54; // push rsp
        let mut rsp_push_info = info.clone();
        rsp_push_info.actions[0] = action(14, U::Push { register: 4 });
        assert!(matches!(
            check(&rsp_push, rsp_push_info).unwind,
            UnwindReport::Conflict { .. }
        ));
        let mut wrong_order = info;
        wrong_order.actions.swap(1, 2);
        assert!(matches!(
            check(&code, wrong_order).unwind,
            UnwindReport::Conflict { .. }
        ));
    }

    #[test]
    fn wide_register_products_keep_only_input_stack_provenance() {
        let product = [
            0x48, 0xf7, 0xe1, // mul rcx
            0x48, 0x8d, 0x04, 0x92, // lea rax, [rdx+rdx*4]
            0xc3,
        ];
        let scalar_input = [&[0xb8, 42, 0, 0, 0][..], &product].concat();
        let stack_input = [&[0x48, 0x89, 0xe0][..], &product].concat();
        let scalar = recover_bytes(&scalar_input);
        let stack = recover_bytes(&stack_input);
        assert!(!scalar.partial, "{:?}", scalar.warnings);
        assert!(stack.partial);
    }

    #[test]
    fn indexed_stack_ranges_cover_guarded_loops_and_constant_indexes() {
        const POSTTEST: &[u8] = &[
            0x48, 0x83, 0xec, 32, // sub rsp, 32
            0x31, 0xc9, // xor ecx, ecx
            0x88, 0x44, 0x0c, 8, // loop: mov [rsp+rcx+8], al
            0xff, 0xc1, // inc ecx
            0x83, 0xf9, 4, // cmp ecx, 4
            0x72, 0xf5, // jb loop
            0x48, 0x83, 0xc4, 32, 0xc3, // add rsp, 32; ret
        ];
        let pretest = &[
            0x48, 0x83, 0xec, 32, 0x31, 0xc9, // sub rsp, 32; xor ecx, ecx
            0x83, 0xf9, 4, 0x73, 8, // loop: cmp ecx, 4; jae done
            0x88, 0x44, 0x0c, 8, 0xff, 0xc1, // mov [rsp+rcx+8], al; inc ecx
            0xeb, 0xf3, // jmp loop
            0x48, 0x83, 0xc4, 32, 0xc3, // done: add rsp, 32; ret
        ];
        let constant_index = &[
            0x48, 0x83, 0xec, 32, 0xb9, 2, 0, 0, 0, // sub rsp, 32; mov ecx, 2
            0x88, 0x44, 0x0c, 8, // mov [rsp+rcx+8], al
            0x48, 0x83, 0xc4, 32, 0xc3, // add rsp, 32; ret
        ];
        for (code, expected) in [
            (POSTTEST, (-24, -20)),
            (pretest, (-24, -20)),
            (constant_index, (-22, -21)),
        ] {
            let frame = recover_bytes(code);
            assert!(!frame.partial, "{:?}", frame.warnings);
            let [access] = frame.indexed_stack_accesses.as_slice() else {
                panic!("{:?}", frame.indexed_stack_accesses);
            };
            assert_eq!((access.entry_start, access.entry_end), expected);
            assert_eq!(access.width, Width::W8);
            assert_eq!(access.kind, AccessKind::Write);
            assert_eq!(access.address.index, Some(Gpr::Rcx));
        }

        let mut out_of_frame = POSTTEST.to_vec();
        out_of_frame[14] = 25;
        let mut unbounded = POSTTEST.to_vec();
        unbounded[12..15].copy_from_slice(&[0x39, 0xd1, 0x90]); // cmp ecx, edx; nop
        let high_initial_bits = [
            &POSTTEST[..4],
            &[0x48, 0xb9, 0, 0, 0, 0, 1, 0, 0, 0], // mov rcx, 0x100000000
            &POSTTEST[6..],
        ]
        .concat();
        let side_entry = [
            &POSTTEST[..4],
            &[0x85, 0xd2, 0x74, 6], // test edx, edx; je inc
            &POSTTEST[4..],
        ]
        .concat();
        for code in [out_of_frame, unbounded, high_initial_bits, side_entry] {
            let frame = recover_bytes(&code);
            assert!(frame.partial, "{code:x?}");
            assert!(frame.indexed_stack_accesses.is_empty(), "{code:x?}");
        }
    }

    #[test]
    fn indexed_stack_bounds_defined_bit_scan_results() {
        let entry = [
            0x48, 0x83, 0xec, 32, // sub rsp,32
            0x89, 0xc8, // mov eax,ecx
        ];
        let nonzero = [0x83, 0xc8, 1]; // or eax,1
        let bsr = [0x0f, 0xbd, 0xc0]; // bsr eax,eax
        let bsf = [0x0f, 0xbc, 0xc0]; // bsf eax,eax
        let xor = [0x83, 0xf0, 28]; // xor eax,28
        let wide_xor = [0x35, 0x80, 0, 0, 0]; // xor eax,128
        let shift = [0xc1, 0xe8, 2]; // shr eax,2
        let store = [0xc6, 0x44, 0x04, 16, 1]; // mov byte ptr [rsp+rax+16],1
        let outside = [0xc6, 0x44, 0x04, 31, 1]; // mov byte ptr [rsp+rax+31],1
        let exit = [0x48, 0x83, 0xc4, 32, 0xc3]; // add rsp,32; ret
        let recover = |guard: &[u8], scan: &[u8], transform: &[u8], store: &[u8]| {
            recover_bytes(
                &[
                    entry.as_slice(),
                    guard,
                    scan,
                    transform,
                    &shift,
                    store,
                    &exit,
                ]
                .concat(),
            )
        };
        let frame = recover(&nonzero, &bsr, &xor, &store);
        let [access] = frame.indexed_stack_accesses.as_slice() else {
            panic!("expected the indexed write: {:?}", frame.warnings);
        };
        assert!(!frame.partial, "{:?}", frame.warnings);
        assert_eq!((access.entry_start, access.entry_end), (-16, -8));
        assert_eq!(access.kind, AccessKind::Write);

        let forward = recover(&nonzero, &bsf, &xor, &store);
        assert!(!forward.partial);
        // Forcing the lowest source bit makes BSF's actual result zero. The
        // range need only include the index reached after XOR and SHR.
        assert!(
            forward
                .indexed_stack_accesses
                .iter()
                .any(|access| { access.entry_start <= -9 && access.entry_end > -9 })
        );
        let allocate = &entry[..4];
        let scan16 = [0x66, 0x0f, 0xbd, 0xc0]; // bsr ax,ax
        let source16 = |value: u32| {
            let eax = [0xb8]; // mov eax,imm32
            recover_bytes(&[allocate, &eax, &value.to_le_bytes(), &scan16, &store, &exit].concat())
        };
        let narrow = source16(1);
        let [access] = narrow.indexed_stack_accesses.as_slice() else {
            panic!("expected the 16-bit scan index: {:?}", narrow.warnings);
        };
        assert!(!narrow.partial);
        assert_eq!((access.entry_start, access.entry_end), (-16, 0));
        for frame in [source16(0x1_0001), source16(0x1_0000)] {
            assert!(frame.partial);
            assert!(frame.indexed_stack_accesses.is_empty());
        }

        let scan64 = [
            0x48, 0x89, 0xc8, // mov rax,rcx
            0x48, 0x83, 0xc8, 1, // or rax,1
            0x48, 0x0f, 0xbd, 0xc0, // bsr rax,rax
            0x48, 0xc1, 0xe8, 3, // shr rax,3
        ];
        let wide = recover_bytes(&[allocate, &scan64, &store, &exit].concat());
        let [access] = wide.indexed_stack_accesses.as_slice() else {
            panic!("expected the 64-bit scan index: {:?}", wide.warnings);
        };
        assert!(!wide.partial);
        assert_eq!((access.entry_start, access.entry_end), (-16, -8));

        let bypass = [0x85, 0xd2, 0x74, 3, 0x83, 0xc8, 1]; // test edx,edx; je scan; or eax,1
        for (guard, transform, store) in [
            (&[][..], xor.as_slice(), store.as_slice()),
            (&bypass[..], xor.as_slice(), store.as_slice()),
            (nonzero.as_slice(), wide_xor.as_slice(), store.as_slice()),
            (nonzero.as_slice(), xor.as_slice(), outside.as_slice()),
        ] {
            let frame = recover(guard, &bsr, transform, store);
            assert!(frame.partial);
            assert!(frame.indexed_stack_accesses.is_empty());
        }
    }

    #[test]
    fn indexed_stack_recovers_an_unsigned_quotient_through_an_exact_spill() {
        let allocate = [0x48, 0x83, 0xec, 64]; // sub rsp, 64
        let byte_dividend = [0x0f, 0xb6, 0xc1]; // movzx eax, cl
        let clear_high = [0x31, 0xd2]; // xor edx, edx
        let divisor = [0xb9, 64, 0, 0, 0]; // mov ecx, 64
        let divide = [0x48, 0xf7, 0xf1]; // div rcx
        let spill = [0x48, 0x89, 0x04, 0x24]; // mov [rsp], rax
        let reload = [0x48, 0x8b, 0x0c, 0x24]; // mov rcx, [rsp]
        let table_read = [0x48, 0x8b, 0x44, 0xcc, 24]; // mov rax, [rsp+rcx*8+24]
        let direct_read = [0x48, 0x8b, 0x44, 0xc4, 24]; // mov rax, [rsp+rax*8+24]
        let release = [0x48, 0x83, 0xc4, 64, 0xc3]; // add rsp, 64; ret
        let recover = |high: &[u8], divisor: &[u8], middle: &[u8], read: &[u8]| {
            recover_bytes(
                &[
                    &allocate[..],
                    &byte_dividend,
                    high,
                    divisor,
                    &divide,
                    middle,
                    read,
                    &release,
                ]
                .concat(),
            )
        };
        let disjoint = [0x48, 0x89, 0x44, 0x24, 16]; // mov [rsp+16], rax
        let round_trip = [&spill[..], &disjoint, &clear_high, &divide, &reload].concat();
        for (middle, read) in [
            (&[][..], &direct_read),
            (round_trip.as_slice(), &table_read),
        ] {
            let frame = recover(&clear_high, &divisor, middle, read);
            assert!(!frame.partial, "{:?}", frame.warnings);
            let [access] = frame.indexed_stack_accesses.as_slice() else {
                panic!("{:?}", frame.indexed_stack_accesses);
            };
            assert_eq!((access.entry_start, access.entry_end), (-40, -8));
            assert_eq!(access.width, Width::W64);
            assert_eq!(access.kind, AccessKind::Read);
        }

        let nonzero_high = [0xba, 1, 0, 0, 0]; // mov edx, 1
        let zero_divisor = [0x31, 0xc9]; // xor ecx, ecx
        for (high, divisor) in [
            (&nonzero_high[..], &divisor[..]),
            (&clear_high, &zero_divisor),
        ] {
            let frame = recover(high, divisor, &[], &direct_read);
            assert!(frame.partial);
            assert!(frame.indexed_stack_accesses.is_empty());
        }

        let partial = [0xc6, 0x44, 0x24, 1, 1]; // mov byte [rsp+1], 1
        let indirect = [0x49, 0x89, 0x00]; // mov [r8], rax
        let indexed_write = [0x48, 0x89, 0x04, 0xc4]; // mov [rsp+rax*8], rax
        let reallocate = [0x48, 0x83, 0xc4, 8, 0x48, 0x83, 0xec, 8];
        for clobber in [
            &partial[..],
            &indirect,
            &indexed_write,
            &reallocate,
            &zero_divisor,
        ] {
            let middle = [&spill[..], clobber, &clear_high, &divide, &reload].concat();
            let frame = recover(&clear_high, &divisor, &middle, &table_read);
            assert!(frame.partial, "{clobber:x?}");
            assert!(
                frame
                    .indexed_stack_accesses
                    .iter()
                    .all(|access| access.kind == AccessKind::Write),
                "{clobber:x?}"
            );
        }
        let skip_store = [0x45, 0x85, 0xc0, 0x74, 4]; // test r8d, r8d; jz reload
        let branched = [&skip_store[..], &spill, &reload].concat();
        let frame = recover(&clear_high, &divisor, &branched, &table_read);
        assert!(frame.partial);
        assert!(frame.indexed_stack_accesses.is_empty());
        let narrow_reload = [0x8b, 0x0c, 0x24]; // mov ecx, [rsp]
        let narrower = [&spill[..], &narrow_reload].concat();
        let frame = recover(&clear_high, &divisor, &narrower, &table_read);
        assert!(frame.partial);
        assert!(frame.indexed_stack_accesses.is_empty());
    }

    #[test]
    fn indexed_stack_pointer_uses_the_value_sampled_at_lea() {
        let allocation = [
            0x48, 0x83, 0xec, 32, // sub rsp, 32
            0x0f, 0xb6, 0xc9, // movzx ecx, cl
        ];
        let sample = [
            0x48, 0xc1, 0xe9, 6, // shr rcx, 6
            0x48, 0x8d, 0x14, 0xcc, // lea rdx, [rsp+rcx*8]
        ];
        let overwrite = [0xb9, 0xff, 0xff, 0xff, 0xff]; // mov ecx, -1
        let load = [0x48, 0x8b, 0x02]; // mov rax, [rdx]
        let release = [0x48, 0x83, 0xc4, 32]; // add rsp, 32
        let ret = [0xc3];
        let recover = |pieces: &[&[u8]]| recover_bytes(&pieces.concat());
        let frame = recover(&[&allocation, &sample, &overwrite, &load, &release, &ret]);
        assert!(!frame.partial, "{:?}", frame.warnings);
        let [address, read] = frame.indexed_stack_accesses.as_slice() else {
            panic!("{:?}", frame.indexed_stack_accesses);
        };
        assert_eq!(address.kind, AccessKind::Address);
        assert_eq!((address.entry_start, address.entry_end), (-32, -7));
        assert_eq!(read.kind, AccessKind::Read);
        assert_eq!(read.width, Width::W64);
        assert_eq!(read.address.base, Some(Gpr::Rdx));
        assert_eq!(read.address.index, None);
        assert_eq!((read.entry_start, read.entry_end), (-32, 0));

        let bad_sample = recover(&[&allocation, &overwrite, &sample, &load, &release, &ret]);
        assert!(bad_sample.partial);
        assert!(bad_sample.indexed_stack_accesses.is_empty());
        let reclaimed = recover(&[&allocation, &sample, &release, &load, &ret]);
        assert!(reclaimed.partial);
        assert_eq!(reclaimed.indexed_stack_accesses.len(), 1);
        assert_eq!(
            reclaimed.indexed_stack_accesses[0].kind,
            AccessKind::Address
        );
    }

    #[test]
    fn narrow_mask_moves_report_exact_stack_and_argument_accesses() {
        let frame = recover_bytes(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0xc5, 0xf9, 0x92, 0xd9, // kmovb k3, ecx
            0xc5, 0xf9, 0x91, 0x5c, 0x24, 0x10, // kmovb [rsp+0x10], k3
            0xc5, 0xf9, 0x90, 0x64, 0x24, 0x10, // kmovb k4, [rsp+0x10]
            0xc5, 0xf9, 0x93, 0xd4, // kmovb edx, k4
            0x89, 0xd0, // mov eax, edx
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ]);
        assert!(!frame.partial);
        let [argument] = frame.arguments.as_slice() else {
            panic!("expected one entry GPR input");
        };
        assert_eq!(argument.register, Gpr::Rcx);
        assert_eq!(argument.uses[0].part, RegisterPart::Low8);
        let slot = frame
            .stack_slots
            .iter()
            .find(|slot| slot.entry_offset == -24)
            .unwrap();
        assert_eq!(slot.width, Some(Width::W8));
        assert!(
            slot.accesses
                .iter()
                .map(|access| access.kind)
                .eq([AccessKind::Write, AccessKind::Read])
        );
    }

    #[test]
    fn evex_merge_retains_only_possible_scalar_entry_bits() {
        for (prefix, zeroing) in [(0x0b, false), (0x8b, true)] {
            let frame = recover_bytes(&[
                0x62, 0xb1, 0x7c, prefix, 0x79, 0xc5, // vcvtps2udq xmm0{k3}{z?}, xmm21
                0xf3, 0x0f, 0x51, 0xd0, // sqrtss xmm2, xmm0
                0xc3,
            ]);
            assert!(!frame.partial);
            assert_eq!(frame.scalar_result, None);
            assert_eq!(confirmed_scalar_argument(&frame, 1), None);
            if zeroing {
                assert!(frame.scalar_arguments.is_empty());
            } else {
                let [argument] = frame.scalar_arguments.as_slice() else {
                    panic!("expected one possible scalar entry input");
                };
                assert_eq!(
                    (argument.register, argument.incoming),
                    (Xmm::Xmm0, IncomingBits::Possible)
                );
            }
        }
    }

    #[test]
    fn half_integer_conversions_keep_exact_memory_width_and_no_wider_float_type() {
        let frame = recover_bytes(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0x62, 0xf5, 0x7e, 0x08, 0x78, 0x44, 0x24, 0x04, // vcvttsh2usi eax, [rsp+8]
            0x62, 0xe5, 0x7d, 0xdc, 0x79, 0x74, 0x24,
            0x08, // vcvtph2uqq zmm22{k4}{z}, [rsp+16]{1to8}
            0x62, 0xf5, 0x7e, 0x08, 0x2a, 0xc1, // vcvtsi2sh xmm0, xmm0, ecx
            0xf3, 0x0f, 0x51, 0xd0, // sqrtss xmm2, xmm0
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ]);
        assert!(!frame.partial, "{:?}", frame.warnings);
        for offset in [-32, -24] {
            let slot = frame
                .stack_slots
                .iter()
                .find(|slot| slot.entry_offset == offset)
                .unwrap();
            assert_eq!(slot.width, Some(Width::W16));
            assert_eq!(slot.accesses.len(), 1);
            assert_eq!(slot.accesses[0].kind, AccessKind::Read);
        }
        assert_eq!(frame.scalar_result, None);
        assert_eq!(confirmed_scalar_argument(&frame, 1), None);
        let [argument] = frame.scalar_arguments.as_slice() else {
            panic!("expected one possible scalar entry input");
        };
        assert_eq!(argument.register, Xmm::Xmm0);
        assert_eq!(argument.incoming, IncomingBits::Possible);
    }

    #[test]
    fn scalar_evidence_tracks_entry_bits_and_requires_a_result_on_every_path() {
        let frame = recover_bytes(&[
            0x85, 0xc0, // test eax, eax
            0x74, 0x04, // je return
            0xf3, 0x0f, 0x10, 0xc1, // movss xmm0, xmm1
            0xc3,
        ]);
        assert!(!frame.partial);
        assert_eq!(frame.scalar_result, None);
        assert_eq!(frame.scalar_arguments.len(), 1);
        assert_eq!(frame.scalar_arguments[0].position, 2);
        assert_eq!(frame.scalar_arguments[0].incoming, IncomingBits::All);

        let frame = recover_bytes(&[
            0xf3, 0x0f, 0x10, 0xc1, // movss xmm0, xmm1
            0xf2, 0x0f, 0x11, 0x01, // movsd [rcx], xmm0
            0xc3,
        ]);
        assert_eq!(frame.scalar_arguments.len(), 2);
        assert_eq!(frame.scalar_arguments[1].position, 1);
        assert_eq!(frame.scalar_arguments[1].incoming, IncomingBits::Some);
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W32));
    }

    #[test]
    fn avx_scalar_merge_records_split_input_bits_without_confirming_a_double() {
        let frame = recover_bytes(&[
            0xc5, 0xfa, 0x10, 0xd1, // vmovss xmm2, xmm0, xmm1
            0xf2, 0x0f, 0x51, 0xc2, // sqrtsd xmm0, xmm2
            0xc3,
        ]);
        let split: Vec<_> = frame
            .scalar_arguments
            .iter()
            .filter(|arg| arg.width == ScalarWidth::W64)
            .map(|arg| (arg.register, arg.incoming))
            .collect();
        assert_eq!(
            split,
            [
                (Xmm::Xmm0, IncomingBits::Some),
                (Xmm::Xmm1, IncomingBits::Some)
            ]
        );
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W64));
        assert!(confirmed_scalar_argument(&frame, 1).is_none());
        assert!(confirmed_scalar_argument(&frame, 2).is_none());
        let frame = recover_bytes(&[0xc5, 0xfa, 0x10, 0xd1, 0xf3, 0x0f, 0x51, 0xc2, 0xc3]);
        assert_eq!(
            confirmed_scalar_argument(&frame, 2).unwrap().width,
            ScalarWidth::W32
        );
        assert!(confirmed_scalar_argument(&frame, 1).is_none());
    }

    #[test]
    fn avx_arithmetic_uses_explicit_low_inputs_and_sqrt_uses_its_merge_input_only_above_the_low_lane()
     {
        let frame = recover_bytes(&[0xc5, 0xea, 0x58, 0xc1, 0xc3]); // vaddss xmm0, xmm2, xmm1
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W32));
        assert!(confirmed_scalar_argument(&frame, 1).is_none());
        for position in [2, 3] {
            assert_eq!(
                confirmed_scalar_argument(&frame, position).unwrap().width,
                ScalarWidth::W32
            );
        }
        let frame = recover_bytes(&[0xc5, 0xeb, 0x51, 0xc1, 0xc3]); // vsqrtsd xmm0, xmm2, xmm1
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W64));
        assert_eq!(
            confirmed_scalar_argument(&frame, 2).unwrap().width,
            ScalarWidth::W64
        );
        assert!(confirmed_scalar_argument(&frame, 3).is_none());
    }

    #[test]
    fn avx_stack_slots_keep_the_full_width_and_zero_all_kills_scalar_inputs() {
        let frame = recover_bytes(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0xc5, 0xfe, 0x7f, 0x04, 0x24, // vmovdqu [rsp], ymm0
            0xc5, 0xfe, 0x6f, 0x0c, 0x24, // vmovdqu ymm1, [rsp]
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ]);
        assert!(!frame.partial);
        let slot = frame
            .stack_slots
            .iter()
            .find(|slot| slot.entry_offset == -40)
            .unwrap();
        assert_eq!(slot.byte_width, Some(32));
        assert!(
            slot.accesses
                .iter()
                .map(|access| access.kind)
                .eq([AccessKind::Write, AccessKind::Read])
        );
        for (prefix, expected) in [(0xf8, true), (0xfc, false)] {
            let frame = recover_bytes(&[
                0xc5, prefix, 0x77, // vzeroupper or vzeroall
                0xf3, 0x0f, 0x51, 0xc1, // sqrtss xmm0, xmm1
                0xc3,
            ]);
            assert_eq!(confirmed_scalar_argument(&frame, 2).is_some(), expected);
        }
    }

    #[test]
    fn scalar_arithmetic_reads_both_argument_lanes_before_writing_the_result() {
        let frame = recover_bytes(&[0xf3, 0x0f, 0x58, 0xc1, 0xc3]); // addss xmm0, xmm1
        assert!(!frame.partial);
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W32));
        assert_eq!(frame.scalar_arguments.len(), 2);
        for (position, register) in [(1, Xmm::Xmm0), (2, Xmm::Xmm1)] {
            let argument = confirmed_scalar_argument(&frame, position).unwrap();
            assert_eq!(
                (argument.register, argument.width),
                (register, ScalarWidth::W32)
            );
        }
    }

    #[test]
    fn scalar_mask_recovers_operands_without_claiming_a_float_return() {
        let frame = recover_bytes(&[
            0xf3, 0x0f, 0x58, 0xc1, // addss xmm0, xmm1
            0xc5, 0xfa, 0xc2, 0xc2, 0x1e, // vcmpss xmm0, xmm0, xmm2, gt_oq
            0xc3,
        ]);
        assert!(!frame.partial);
        assert_eq!(frame.scalar_result, None);
        assert_eq!(frame.scalar_arguments.len(), 3);
        assert!(confirmed_scalar_argument(&frame, 3).is_some());
    }

    #[test]
    fn scalar_read_traces_a_whole_register_copy_to_the_incoming_position() {
        let setup = [
            0x0f, 0x28, 0xc8, // movaps xmm1, xmm0
            0x0f, 0x57, 0xc0, // xorps xmm0, xmm0
        ];
        let code = [&setup[..], &[0xf2, 0x0f, 0x51, 0xc1, 0xc3]].concat(); // sqrtsd xmm0, xmm1
        let frame = recover_bytes(&code);
        assert!(!frame.partial);
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W64));
        let [argument] = frame.scalar_arguments.as_slice() else {
            panic!("expected only the forwarded input");
        };
        assert_eq!((argument.position, argument.register), (1, Xmm::Xmm0));
        assert_eq!(
            (argument.width, argument.incoming),
            (ScalarWidth::W64, IncomingBits::All)
        );
        let copy_only = [&setup[..], &[0xc3]].concat();
        assert!(recover_bytes(&copy_only).scalar_arguments.is_empty());
    }

    #[test]
    fn packed_stack_store_clobbers_the_second_half_of_its_byte_range() {
        let entry = 0x1400_01000;
        let cancel = Cancellation::NEVER;
        let setup = [
            0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
            0x48, 0xc7, 0x44, 0x24, 0x28, 0x34, 0x12, 0x00,
            0x00, // mov qword [rsp+0x28], 0x1234
        ];
        let tail = [0xe8, 0x05, 0, 0, 0, 0x48, 0x83, 0xc4, 0x38, 0xc3]; // call; restore; ret
        for packed in [false, true] {
            let store: &[u8] = if packed {
                &[0x0f, 0x29, 0x44, 0x24, 0x20]
            } else {
                &[]
            };
            let bytes = [&setup[..], store, &tail[..]].concat();
            let decoded = crate::disasm::disassemble_linear(&bytes, entry, 64);
            let function = lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
            let layout = flow::Layout::new(&function, cancel).unwrap();
            let ssa = flow::Ssa::build(&layout, cancel).unwrap();
            let (frame, states) = recover(&function, Ok(None), cancel).unwrap();
            let accesses =
                calls::stack::Accesses::new(&layout, &ssa, &states, &frame.stack_slots, cancel)
                    .unwrap();
            let (_, value) = accesses
                .outgoing_slice(2 + usize::from(packed), 0x28, Width::W64, cancel)
                .unwrap();
            if packed {
                let slot = frame
                    .stack_slots
                    .iter()
                    .find(|slot| slot.byte_width == Some(16))
                    .unwrap();
                assert_eq!(
                    (slot.entry_offset, slot.width, slot.region),
                    (-24, None, StackRegion::Local)
                );
                assert_eq!(slot.accesses[0].kind, AccessKind::Write);
                assert_eq!(value, calls::ValueOrigin::Unknown);
            } else {
                assert!(matches!(
                    value,
                    calls::ValueOrigin::Constant { bits: 0x1234, .. }
                ));
            }
        }
    }
}
