//! Bounded concrete evaluation of lifted Win64 code. Addresses refer only
//! to caller-provided model memory and decoded instruction records.

pub(crate) mod differential;
mod estimate;
mod evex;
mod integer;
pub(crate) mod probe;
mod scalar;
mod vector_effects;

use super::*;
use crate::analysis::MAX_INSTRUCTION_COUNT;
use crate::cancellation::Cancellation;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

pub const MAX_STEPS: u32 = 100_000;
pub const MAX_MEMORY_BYTES: usize = 1024 * 1024;
pub const MAX_MEMORY_REGIONS: usize = 64;
const MAX_CALL_DEPTH: usize = 8;
pub(crate) const MAX_CALL_VISITS: usize = 32;
const MAX_CALL_STACK_ARGUMENTS: u8 = 32;
const MAX_MEMORY_WRITE_EVENTS: usize = MAX_STEPS as usize;
/// A separate work budget for byte iterations inside one or more REP instructions.
const MAX_REPEATED_BYTES: u32 = MAX_STEPS;
const XMM_BYTES: usize = 16;
const YMM_BYTES: usize = 32;

macro_rules! integer_effects {
    () => {
        Operation::Nop
            | Operation::SetDirection { .. }
            | Operation::RepeatByte { .. }
            | Operation::Move { .. }
            | Operation::Address { .. }
            | Operation::Update { .. }
            | Operation::CarryArithmetic { .. }
            | Operation::Compare { .. }
            | Operation::ConditionalMove { .. }
            | Operation::SetCondition { .. }
            | Operation::Multiply { .. }
            | Operation::WideMultiply { .. }
            | Operation::SignExtendDividend { .. }
            | Operation::SignedDivide { .. }
            | Operation::UnsignedDivide { .. }
            | Operation::BitTest { .. }
            | Operation::BitScanForward { .. }
            | Operation::BitScanReverse { .. }
            | Operation::BitComplement { .. }
            | Operation::BitReset { .. }
            | Operation::BitSet { .. }
            | Operation::Negate { .. }
            | Operation::BitNot { .. }
            | Operation::Shift { .. }
            | Operation::FlaglessShift { .. }
            | Operation::FlaglessRotateRight { .. }
            | Operation::DoubleShift { .. }
            | Operation::CarryRotate { .. }
            | Operation::CarryControl { .. }
            | Operation::Push { .. }
            | Operation::Pop { .. }
    };
}

pub(crate) fn supports_integer_effect(operation: &Operation) -> bool {
    matches!(operation, integer_effects!())
}

macro_rules! vector_effects {
    () => {
        Operation::BitsToXmm { .. }
            | Operation::XmmToBits { .. }
            | Operation::CopyLow64BitsXmm { .. }
            | Operation::ScalarMove { .. }
            | Operation::MergeAvxScalar { .. }
            | Operation::LoadAvxScalar { .. }
            | Operation::ScalarArithmetic { .. }
            | Operation::AvxScalarArithmetic { .. }
            | Operation::ScalarSqrt { .. }
            | Operation::AvxScalarSqrt { .. }
            | Operation::ScalarCompare { .. }
            | Operation::AvxPackedArithmetic { .. }
            | Operation::AvxPackedSqrt { .. }
            | Operation::FusedMultiplyAdd { .. }
            | Operation::FloatMaskCompare { .. }
            | Operation::PackedConvert { .. }
            | Operation::WidenF16 { .. }
            | Operation::NarrowF16 { .. }
            | Operation::EstimateFloat { .. }
            | Operation::SignedToScalar { .. }
            | Operation::ScalarToSigned { .. }
            | Operation::UnsignedToScalar { .. }
            | Operation::ScalarToUnsigned { .. }
            | Operation::IntegerToHalf { .. }
            | Operation::HalfToInteger { .. }
            | Operation::ConvertScalar { .. }
            | Operation::ZeroXmm { .. }
            | Operation::EvexFusedMultiplyAdd { .. }
            | Operation::EvexPackedUnsigned { .. }
            | Operation::PackedHalfInteger { .. }
            | Operation::MoveMask { .. }
            | Operation::CopyXmm { .. }
            | Operation::PackedDword { .. }
            | Operation::ShiftXmmBytesRight { .. }
            | Operation::LoadXmm { .. }
            | Operation::StoreXmm { .. }
            | Operation::CopyVector { .. }
            | Operation::LoadVector { .. }
            | Operation::StoreVector { .. }
            | Operation::ZeroVectorUpper
            | Operation::ZeroVectors
            | Operation::ZeroVector { .. }
            | Operation::LoadMxcsr { .. }
            | Operation::StoreMxcsr { .. }
    };
}

pub(crate) fn supports_vector_effect(operation: &Operation) -> bool {
    matches!(operation, vector_effects!())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EvalError {
    #[error("modeled execution was canceled")]
    Cancelled,
    #[error("unsupported IR schema version {0}")]
    Schema(u32),
    #[error("invalid or overlapping instruction span at {0:#x}")]
    InstructionSpan(u64),
    #[error("instruction count exceeds the model budget")]
    InstructionBudget,
    #[error("no lifted instruction at {0:#x}")]
    MissingInstruction(u64),
    #[error("step budget exhausted at {0:#x}")]
    StepBudget(u64),
    #[error("repeated byte budget exhausted at {0:#x}")]
    RepeatBudget(u64),
    #[error("repeated byte instruction at {0:#x} reads an unknown direction flag")]
    UnknownDirection(u64),
    #[error("unsupported operation at {0:#x}")]
    Unsupported(u64),
    #[error("indirect jump at {source_va:#x} produced unverified target {target_va:#x}")]
    UnverifiedSwitchTarget { source_va: u64, target_va: u64 },
    #[error("indirect jump at {source_va:#x} computed {target_va:#x}, expected {expected:#x}")]
    UnverifiedIndirectTarget {
        source_va: u64,
        target_va: u64,
        expected: u64,
    },
    #[error(
        "indirect jump at {source_va:#x} read selector slot {actual} from {entry_va:#x}, expected {expected}"
    )]
    UnverifiedSwitchRemap {
        source_va: u64,
        entry_va: u64,
        expected: u32,
        actual: u64,
    },
    #[error(
        "dispatcher shortcut at {jump_va:#x} expected {expected:#x} at {va:#x}, found {actual:#x}"
    )]
    ChangedShortcutRead {
        jump_va: u64,
        va: u64,
        expected: u64,
        actual: u64,
    },
    #[error("invalid IR operand or combined effects")]
    InvalidOperand,
    #[error("division by zero at {0:#x}")]
    DivideByZero(u64),
    #[error("division quotient overflows its destination at {0:#x}")]
    DivideOverflow(u64),
    #[error("branch condition reads undefined flag {0}")]
    UndefinedFlag(&'static str),
    #[error("memory region is empty, overlapping, out of range, or over budget")]
    InvalidMapping,
    #[error("modeled execution depends on uninitialized register {0:?}")]
    UninitializedRegister(Register),
    #[error("modeled execution depends on uninitialized scalar in {0:?}")]
    UninitializedScalar(Xmm),
    #[error("modeled execution depends on an uninitialized {width:?} vector at {register:?}")]
    UninitializedVector { register: Xmm, width: VectorWidth },
    #[error("modeled execution depends on uninitialized lane {lane} in {register:?}")]
    UninitializedVectorLane { register: Xmm, lane: u8 },
    #[error("modeled execution depends on uninitialized mask {0:?}")]
    UninitializedMask(MaskRegister),
    #[error("reserved MXCSR bits in {value:#010x} at {va:#x}")]
    InvalidMxcsr { va: u64, value: u32 },
    #[error("unmasked SIMD floating-point exception {exceptions:#04x} at {va:#x}")]
    SimdFloatingPoint { va: u64, exceptions: u16 },
    #[error("{operation:?} estimate at {va:#x}, lane {lane}, depends on the processor")]
    ApproximateFloatEstimate {
        va: u64,
        operation: FloatEstimate,
        lane: u8,
    },
    #[error("the current host cannot execute the requested {operation:?} estimate at {va:#x}")]
    HostFloatEstimateUnavailable { va: u64, operation: FloatEstimate },
    #[error("modeled execution depends on uninitialized memory at {0:#x}")]
    UninitializedMemory(u64),
    #[error("cannot {access} {bytes} byte(s) of modeled memory at {address:#x}")]
    Memory {
        access: &'static str,
        address: u64,
        bytes: usize,
    },
    #[error("memory operand at {address:#x} requires {alignment}-byte alignment at {va:#x}")]
    MisalignedMemory {
        va: u64,
        address: u64,
        alignment: u8,
    },
    #[error("return at {0:#x} does not match the modeled caller frame")]
    ReturnFrame(u64),
    #[error("modeled call limit or recursion at {0:#x}")]
    CallBudget(u64),
    #[error("modeled call argument count exceeds the stack argument budget")]
    CallArgumentsBudget,
    #[error("modeled memory write trace exceeds its event budget")]
    MemoryWriteBudget,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flags {
    pub carry: Option<bool>,
    pub parity: Option<bool>,
    pub auxiliary: Option<bool>,
    pub zero: Option<bool>,
    pub sign: Option<bool>,
    pub overflow: Option<bool>,
}

struct Region {
    base: u64,
    end: u64,
    bytes: Vec<u8>,
    writable: bool,
    origins: Option<Vec<ByteOrigin>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ByteOrigin {
    Unknown,
    Seed,
    Written(Source),
}

pub struct Machine {
    registers: [u64; 16],
    xmm: [u128; Xmm::ALL.len()],
    xmm_initialized: [u128; Xmm::ALL.len()],
    ymm_upper: [u128; Xmm::ALL.len()],
    ymm_upper_initialized: [u128; Xmm::ALL.len()],
    zmm_upper: [[u128; 2]; Xmm::ALL.len()],
    zmm_upper_initialized: [[u128; 2]; Xmm::ALL.len()],
    masks: [u64; MaskRegister::ALL.len()],
    mask_initialized: [bool; MaskRegister::ALL.len()],
    mxcsr: u16,
    host_float_estimates: bool,
    pub flags: Flags,
    direction_flag: Option<bool>,
    repeated_bytes: u32,
    memory: Vec<Region>,
    gpr_known: [u64; 16],
    strict: bool,
    writer: Option<Source>,
    memory_writes: Option<Vec<MemoryWrite>>,
    external_memory_return_slot: Option<u64>,
    #[cfg(test)]
    memory_read_watch: Option<(u64, std::cell::Cell<u32>)>,
}

impl Default for Machine {
    fn default() -> Self {
        Self {
            registers: [0; 16],
            xmm: [0; Xmm::ALL.len()],
            xmm_initialized: [0; Xmm::ALL.len()],
            ymm_upper: [0; Xmm::ALL.len()],
            ymm_upper_initialized: [0; Xmm::ALL.len()],
            zmm_upper: [[0; 2]; Xmm::ALL.len()],
            zmm_upper_initialized: [[0; 2]; Xmm::ALL.len()],
            masks: [0; MaskRegister::ALL.len()],
            mask_initialized: [false; MaskRegister::ALL.len()],
            mxcsr: scalar::RESET_MXCSR,
            host_float_estimates: false,
            flags: Flags::default(),
            direction_flag: None,
            repeated_bytes: 0,
            memory: Vec::new(),
            gpr_known: [u64::MAX; 16],
            strict: false,
            writer: None,
            memory_writes: None,
            external_memory_return_slot: None,
            #[cfg(test)]
            memory_read_watch: None,
        }
    }
}

/// One modeled store, in execution order. Unknown bytes contain `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryWrite {
    pub source: Source,
    pub address: u64,
    pub bytes: Vec<Option<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchOutcome {
    pub source_va: u64,
    pub taken: bool,
    pub next_va: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchOutcome {
    pub source_va: u64,
    pub case_index: u32,
    pub remapped_slot: Option<u32>,
    pub target_va: u64,
}

pub struct Execution {
    pub machine: Machine,
    pub steps: u32,
    pub branches: Vec<BranchOutcome>,
    pub switches: Vec<SwitchOutcome>,
    pub return_address: u64,
}

pub(crate) struct CallVisit {
    pub caller: u64,
    pub source: Source,
    pub steps: u32,
}

/// Optional controls for the shared evaluator. Stops never dispatch native code.
#[derive(Default)]
pub(crate) struct RunOptions<'a> {
    pub start_va: Option<u64>,
    pub stop_vas: Option<&'a BTreeSet<u64>>,
    pub stop_on_indirect: bool,
    pub external_calls: Option<ExternalCalls>,
    /// Terminal import sites and their expected evaluator-only targets.
    pub external_tail_calls: Option<&'a BTreeMap<u64, u64>>,
}

#[derive(Clone, Copy)]
pub(crate) struct ExternalCalls {
    pub seed: u64,
    pub stack_arguments: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallEvent {
    pub source: Source,
    pub target: u64,
    pub direction_flag: Option<bool>,
    /// RCX, RDX, R8, and R9. An absent value has no known model input.
    pub arguments: [Option<u64>; 4],
    /// XMM0 through XMM3 as observed before the call changes volatile state.
    pub xmm_arguments: [XmmArgument; 4],
    pub stack_arguments: Vec<Option<u64>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct XmmArgument {
    /// Argument bits, with unknown bits cleared.
    pub bits: u128,
    /// Each set bit identifies a defined bit in the argument.
    pub known: u128,
}

#[allow(
    dead_code,
    reason = "C2 clients consume different parts of an observed step"
)]
pub(crate) struct StepEvent<'a> {
    /// One-based index, matching the count of executed instructions.
    pub step: u32,
    pub source: Source,
    pub machine: &'a Machine,
}

pub(crate) type StepObserver<'a> = dyn for<'m> FnMut(StepEvent<'m>) -> ControlFlow<()> + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopKind {
    Returned,
    ReachedVa,
    /// The transfer has not executed. Its computed destination may be available.
    Indirect {
        target: Option<u64>,
    },
    Observer,
    UnmodeledCall(Source),
}

pub(crate) struct RunOutcome {
    pub machine: Machine,
    pub steps: u32,
    pub branches: Vec<BranchOutcome>,
    pub switches: Vec<SwitchOutcome>,
    pub return_address: Option<u64>,
    pub stop_va: u64,
    pub stop: StopKind,
    pub calls: Vec<CallEvent>,
}

impl RunOutcome {
    fn legacy(self) -> (Execution, Option<Source>) {
        let call = match self.stop {
            StopKind::UnmodeledCall(source) => Some(source),
            _ => None,
        };
        (
            Execution {
                machine: self.machine,
                steps: self.steps,
                branches: self.branches,
                switches: self.switches,
                return_address: self
                    .return_address
                    .expect("legacy execution requires a framed entry"),
            },
            call,
        )
    }
}

#[derive(Default)]
struct RunTrace {
    branches: Vec<BranchOutcome>,
    switches: Vec<SwitchOutcome>,
    calls: Vec<CallEvent>,
}

impl RunTrace {
    fn finish(
        self,
        mut machine: Machine,
        steps: u32,
        stop_va: u64,
        stop: StopKind,
        frame: Option<ReturnSlot>,
    ) -> RunOutcome {
        machine.writer = None;
        RunOutcome {
            machine,
            steps,
            branches: self.branches,
            switches: self.switches,
            calls: self.calls,
            return_address: frame.map(|slot| slot.va),
            stop_va,
            stop,
        }
    }
}

struct RunHooks<'a, 'o, 'event> {
    options: RunOptions<'a>,
    observer: Option<&'o mut StepObserver<'event>>,
    frame_required: bool,
}

impl RunHooks<'_, '_, '_> {
    fn legacy() -> Self {
        Self {
            options: RunOptions::default(),
            observer: None,
            frame_required: true,
        }
    }
}

struct IndexedFunction<'a> {
    function: &'a Function,
    instructions: BTreeMap<u64, &'a Instruction>,
    captures: BTreeMap<u64, (u64, Register)>,
}

impl<'a> IndexedFunction<'a> {
    fn new(function: &'a Function) -> Result<Self, EvalError> {
        Ok(Self {
            function,
            instructions: index_instructions(function)?,
            captures: function
                .jump_tables
                .iter()
                .filter_map(|table| {
                    Some((table.selector_va()?, (table.dispatch_va, table.selector)))
                })
                .collect(),
        })
    }

    fn contains_address(&self, va: u64) -> bool {
        self.instructions
            .range(..=va)
            .next_back()
            .and_then(|(_, instruction)| instruction.source.next_va())
            .is_some_and(|end| va < end)
    }
}

struct CallModel<'f, 'o> {
    helpers: BTreeMap<u64, IndexedFunction<'f>>,
    observe: &'o mut dyn FnMut(CallVisit, &Machine),
}

struct ActiveFrame<'a> {
    code: &'a IndexedFunction<'a>,
    return_slot: Option<ReturnSlot>,
    selectors: BTreeMap<u64, u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct ReturnSlot {
    rsp: u64,
    va: u64,
}

fn pack_ymm([lower, upper]: [u128; 2]) -> [u8; YMM_BYTES] {
    let mut bytes = [0; YMM_BYTES];
    let (low, high) = bytes.split_at_mut(XMM_BYTES);
    low.copy_from_slice(&lower.to_le_bytes());
    high.copy_from_slice(&upper.to_le_bytes());
    bytes
}

fn unpack_ymm(bytes: [u8; YMM_BYTES]) -> [u128; 2] {
    let (low, high) = bytes.split_at(XMM_BYTES);
    [
        u128::from_le_bytes(low.try_into().unwrap()),
        u128::from_le_bytes(high.try_into().unwrap()),
    ]
}

fn mix_call_state(mut bits: u64) -> u64 {
    bits = (bits ^ (bits >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    bits = (bits ^ (bits >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    bits ^ (bits >> 31)
}

impl Machine {
    /// Seed DF. A set direction flag makes string instructions decrement.
    pub fn set_direction_flag(&mut self, backwards: bool) {
        self.direction_flag = Some(backwards);
    }

    pub fn direction_flag(&self) -> Option<bool> {
        self.direction_flag
    }

    pub(crate) fn reset_repeat_budget(&mut self) {
        self.repeated_bytes = 0;
    }

    pub(crate) fn strict() -> Self {
        Self {
            gpr_known: [0; 16],
            strict: true,
            ..Self::default()
        }
    }

    /// Record subsequent instruction writes, including overwritten bytes.
    /// Mapping and seeding memory do not create events.
    pub fn with_memory_write_trace(mut self) -> Self {
        self.memory_writes = Some(Vec::new());
        self
    }

    pub fn memory_writes(&self) -> Option<&[MemoryWrite]> {
        self.memory_writes.as_deref()
    }

    /// Enable bounded synthetic memory effects for external call replay.
    /// Establish the root return slot before any instruction changes RSP.
    pub(crate) fn with_external_call_memory(mut self) -> Result<Self, EvalError> {
        self.external_memory_return_slot = Some(self.return_slot()?.rsp);
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn watch_memory_reads(mut self, address: u64) -> Self {
        self.memory_read_watch = Some((address, std::cell::Cell::new(0)));
        self
    }

    #[cfg(test)]
    pub(crate) fn watched_memory_read_count(&self) -> u32 {
        self.memory_read_watch
            .as_ref()
            .map_or(0, |(_, count)| count.get())
    }

    /// Use the current x86-64 host's SSE and AVX estimates for reciprocal
    /// instructions. By default only processor-independent results are returned.
    pub fn enable_host_float_estimates(&mut self) {
        self.host_float_estimates = true;
    }

    /// Raw register storage. Use `known_register` to check definedness.
    pub fn register(&self, register: Gpr) -> u64 {
        self.registers[register as usize]
    }

    pub fn set_register(&mut self, register: Gpr, value: u64) {
        self.registers[register as usize] = value;
        self.gpr_known[register as usize] = u64::MAX;
    }

    pub fn xmm(&self, register: Xmm) -> u128 {
        self.xmm[register as usize]
    }

    pub(crate) fn xmm_known(&self, register: Xmm) -> u128 {
        self.xmm_initialized[register as usize]
    }

    pub fn set_xmm(&mut self, register: Xmm, bits: u128) {
        self.xmm[register as usize] = bits;
        self.xmm_initialized[register as usize] = u128::MAX;
    }

    /// The lower and upper 128-bit halves of the same-numbered YMM register.
    pub fn ymm(&self, register: Xmm) -> [u128; 2] {
        [self.xmm(register), self.ymm_upper[register as usize]]
    }

    pub fn set_ymm(&mut self, register: Xmm, [lower, upper]: [u128; 2]) {
        self.set_xmm(register, lower);
        self.set_ymm_upper(register, upper, u128::MAX);
    }

    /// Four 128-bit chunks of the full vector register, in low-to-high order.
    pub fn zmm(&self, register: Xmm) -> [u128; 4] {
        let [low, next] = self.ymm(register);
        let [high, top] = self.zmm_upper[register as usize];
        [low, next, high, top]
    }

    pub fn set_zmm(&mut self, register: Xmm, bits: [u128; 4]) {
        self.write_zmm(register, bits, [u128::MAX; 4]);
    }

    pub fn mask(&self, register: MaskRegister) -> u64 {
        self.masks[register as usize]
    }

    pub fn set_mask(&mut self, register: MaskRegister, bits: u64) {
        self.masks[register as usize] = bits;
        self.mask_initialized[register as usize] = true;
    }

    fn write_vex_ymm(&mut self, register: Xmm, bits: [u128; 2]) {
        self.set_ymm(register, bits);
        self.clear_zmm_upper(register);
    }

    fn clear_zmm_upper(&mut self, register: Xmm) {
        self.zmm_upper[register as usize] = [0; 2];
        self.zmm_upper_initialized[register as usize] = [u128::MAX; 2];
    }

    fn set_ymm_upper(&mut self, register: Xmm, bits: u128, known: u128) {
        self.ymm_upper[register as usize] = bits;
        self.ymm_upper_initialized[register as usize] = known;
    }

    fn copy_xmm(&mut self, destination: Xmm, source: Xmm) {
        self.xmm[destination as usize] = self.xmm(source);
        self.xmm_initialized[destination as usize] = self.xmm_initialized[source as usize];
    }

    pub fn mxcsr(&self) -> u16 {
        self.mxcsr
    }

    pub fn set_mxcsr(&mut self, bits: u16) {
        self.mxcsr = bits;
    }

    pub(crate) fn scalar_return_bits(&self, width: ScalarWidth) -> Result<u64, EvalError> {
        Ok(self.read_scalar(Xmm::Xmm0, u128::from(width.width().mask()))? as u64)
    }

    pub(crate) fn integer_return_bits(&self, width: Width) -> Result<u64, EvalError> {
        let part = match width {
            Width::W8 => RegisterPart::Low8,
            Width::W16 => RegisterPart::Low16,
            Width::W32 => RegisterPart::Low32,
            Width::W64 => RegisterPart::Full64,
        };
        self.read_register(Register {
            parent: Gpr::Rax,
            part,
        })
    }

    fn read_scalar(&self, register: Xmm, mask: u128) -> Result<u128, EvalError> {
        if self.strict && self.xmm_initialized[register as usize] & mask != mask {
            return Err(EvalError::UninitializedScalar(register));
        }
        Ok(self.xmm(register) & mask)
    }

    fn write_scalar(&mut self, register: Xmm, mask: u128, bits: u128) {
        self.xmm[register as usize] = (self.xmm(register) & !mask) | (bits & mask);
        self.xmm_initialized[register as usize] |= mask;
    }

    fn write_avx_scalar(
        &mut self,
        destination: Xmm,
        merge: Xmm,
        mask: u128,
        bits: u128,
        known: u128,
    ) {
        let merged = (self.xmm(merge) & !mask) | (bits & mask);
        let known = (self.xmm_initialized[merge as usize] & !mask) | (known & mask);
        self.xmm[destination as usize] = merged;
        self.xmm_initialized[destination as usize] = known;
        self.set_ymm_upper(destination, 0, u128::MAX);
        self.clear_zmm_upper(destination);
    }

    fn finish_scalar_result(
        &mut self,
        va: u64,
        destination: Xmm,
        merge: Option<Xmm>,
        mask: u128,
        (bits, exceptions): (u64, u16),
    ) -> Result<(), EvalError> {
        self.raise_mxcsr(va, exceptions)?;
        if let Some(merge) = merge {
            self.write_avx_scalar(destination, merge, mask, u128::from(bits), mask);
        } else {
            self.write_scalar(destination, mask, u128::from(bits));
        }
        Ok(())
    }

    fn read_scalar_source(&self, source: ScalarLocation, width: Width) -> Result<u64, EvalError> {
        match source {
            ScalarLocation::Xmm { register } => {
                Ok(self.read_scalar(register, u128::from(width.mask()))? as u64)
            }
            ScalarLocation::Memory { address } => self.read(Location::Memory { address, width }),
        }
    }

    fn raise_mxcsr(&mut self, va: u64, exceptions: u16) -> Result<(), EvalError> {
        self.mxcsr |= exceptions;
        let unmasked = exceptions & !scalar::masks(self.mxcsr);
        if unmasked != 0 {
            return Err(EvalError::SimdFloatingPoint {
                va,
                exceptions: unmasked,
            });
        }
        Ok(())
    }

    /// Read a register only when the entire value is defined.
    pub fn known_register(&self, register: Gpr) -> Result<u64, EvalError> {
        self.read_register(Register {
            parent: register,
            part: RegisterPart::Full64,
        })
    }

    pub fn map_memory(
        &mut self,
        base: u64,
        bytes: Vec<u8>,
        writable: bool,
    ) -> Result<(), EvalError> {
        let used = self
            .memory
            .iter()
            .map(|region| region.bytes.len())
            .sum::<usize>();
        if bytes.is_empty()
            || bytes.len() > MAX_MEMORY_BYTES - used
            || self.memory.len() >= MAX_MEMORY_REGIONS
        {
            return Err(EvalError::InvalidMapping);
        }
        let end = base
            .checked_add(bytes.len() as u64)
            .ok_or(EvalError::InvalidMapping)?;
        if self
            .memory
            .iter()
            .any(|region| region.base < end && base < region.end)
        {
            return Err(EvalError::InvalidMapping);
        }
        self.memory.push(Region {
            base,
            end,
            bytes,
            writable,
            origins: None,
        });
        Ok(())
    }

    pub(crate) fn map_stack(
        &mut self,
        base: u64,
        size: usize,
        rsp: u64,
        caller: u64,
    ) -> Result<(), EvalError> {
        if size > MAX_MEMORY_BYTES {
            return Err(EvalError::InvalidMapping);
        }
        self.map_memory(base, vec![0; size], true)?;
        self.memory
            .last_mut()
            .expect("the stack region was mapped")
            .origins = Some(vec![ByteOrigin::Unknown; size]);
        self.set_register(Gpr::Rsp, rsp);
        self.write_memory(rsp, Width::W64, caller)
    }

    pub(super) fn written_byte(&self, va: u64) -> Option<(u8, Source)> {
        let (index, offset) = self.region(va, 1, false).ok()?;
        let region = &self.memory[index];
        let ByteOrigin::Written(source) = region.origins.as_ref()?[offset] else {
            return None;
        };
        Some((region.bytes[offset], source))
    }

    pub fn read_memory(&self, address: u64, width: Width) -> Result<u64, EvalError> {
        self.read_memory_with_seed(address, width, false)
    }

    fn read_memory_with_seed(
        &self,
        address: u64,
        width: Width,
        allow_seed: bool,
    ) -> Result<u64, EvalError> {
        let count = (width.bits() / 8) as usize;
        let (index, offset) = self.region(address, count, false)?;
        if let Some(origins) = &self.memory[index].origins
            && let Some(index) = origins[offset..offset + count].iter().position(|origin| {
                *origin == ByteOrigin::Unknown || (!allow_seed && *origin == ByteOrigin::Seed)
            })
        {
            return Err(EvalError::UninitializedMemory(address + index as u64));
        }
        let mut bytes = [0; 8];
        bytes[..count].copy_from_slice(&self.memory[index].bytes[offset..offset + count]);
        #[cfg(test)]
        if let Some((watched, count)) = &self.memory_read_watch
            && *watched == address
        {
            count.set(count.get().saturating_add(1));
        }
        Ok(u64::from_le_bytes(bytes))
    }

    pub(crate) fn write_memory(
        &mut self,
        address: u64,
        width: Width,
        value: u64,
    ) -> Result<(), EvalError> {
        let count = (width.bits() / 8) as usize;
        let (index, offset) = self.region(address, count, true)?;
        let bytes = value.to_le_bytes();
        let bytes = &bytes[..count];
        self.record_memory_write(address, bytes.iter().copied().map(Some))?;
        self.memory[index].bytes[offset..offset + count].copy_from_slice(bytes);
        if let Some(origins) = &mut self.memory[index].origins {
            origins[offset..offset + count]
                .fill(self.writer.map_or(ByteOrigin::Seed, ByteOrigin::Written));
        }
        Ok(())
    }

    fn record_memory_write(
        &mut self,
        address: u64,
        bytes: impl Iterator<Item = Option<u8>>,
    ) -> Result<(), EvalError> {
        if let (Some(trace), Some(source)) = (&mut self.memory_writes, self.writer) {
            if trace.len() >= MAX_MEMORY_WRITE_EVENTS {
                return Err(EvalError::MemoryWriteBudget);
            }
            trace.push(MemoryWrite {
                source,
                address,
                bytes: bytes.collect(),
            });
        }
        Ok(())
    }

    fn region(&self, address: u64, count: usize, write: bool) -> Result<(usize, usize), EvalError> {
        let result = address.checked_add(count as u64).and_then(|end| {
            self.memory.iter().enumerate().find(|(_, region)| {
                region.base <= address && end <= region.end && (!write || region.writable)
            })
        });
        result
            .map(|(index, region)| (index, (address - region.base) as usize))
            .ok_or(EvalError::Memory {
                access: if write { "write" } else { "read" },
                address,
                bytes: count,
            })
    }

    fn packed_address(
        &self,
        va: u64,
        address: Address,
        width: VectorWidth,
        aligned: bool,
    ) -> Result<u64, EvalError> {
        let address = self.address(address)?;
        if aligned && !address.is_multiple_of(u64::from(width.bytes())) {
            return Err(EvalError::MisalignedMemory {
                va,
                address,
                alignment: width.bytes(),
            });
        }
        Ok(address)
    }

    fn packed_memory<const N: usize>(
        &self,
        address: u64,
        write: bool,
    ) -> Result<[(usize, usize); N], EvalError> {
        if let Ok((region, start)) = self.region(address, N, write) {
            return Ok(std::array::from_fn(|offset| (region, start + offset)));
        }
        // An unaligned transfer can cross adjacent mappings. Check every byte
        // before committing a store so a gap or read-only region cannot cause a partial write.
        let fault = || EvalError::Memory {
            access: if write { "write" } else { "read" },
            address,
            bytes: N,
        };
        address.checked_add(N as u64).ok_or_else(fault)?;
        let mut cells = [(0, 0); N];
        for (byte, cell) in cells.iter_mut().enumerate() {
            *cell = self
                .region(address + byte as u64, 1, write)
                .map_err(|_| fault())?;
        }
        Ok(cells)
    }

    fn read_packed<const N: usize>(&self, address: u64) -> Result<([u8; N], [u8; N]), EvalError> {
        let cells = self.packed_memory::<N>(address, false)?;
        let mut bytes = [0; N];
        let mut known = [u8::MAX; N];
        for (byte, (index, offset)) in cells.into_iter().enumerate() {
            let region = &self.memory[index];
            bytes[byte] = region.bytes[offset];
            if region
                .origins
                .as_ref()
                .is_some_and(|origins| !matches!(origins[offset], ByteOrigin::Written(_)))
            {
                known[byte] = 0;
            }
        }
        Ok((bytes, known))
    }

    fn read_known_packed<const N: usize>(&self, address: u64) -> Result<[u8; N], EvalError> {
        let (bits, known) = self.read_packed::<N>(address)?;
        if let Some(offset) = known.iter().position(|&byte| byte != u8::MAX) {
            return Err(EvalError::UninitializedMemory(address + offset as u64));
        }
        Ok(bits)
    }

    fn read_packed_value(
        &self,
        source: PackedLocation,
        width: VectorWidth,
    ) -> Result<[u8; YMM_BYTES], EvalError> {
        match source {
            PackedLocation::Register { register } => {
                let index = register as usize;
                if self.strict
                    && (self.xmm_initialized[index] != u128::MAX
                        || (width == VectorWidth::W256
                            && self.ymm_upper_initialized[index] != u128::MAX))
                {
                    return Err(EvalError::UninitializedVector { register, width });
                }
                Ok(pack_ymm(self.ymm(register)))
            }
            PackedLocation::Memory { address } => {
                let address = self.address(address)?;
                match width {
                    VectorWidth::W128 => {
                        let mut bytes = [0; YMM_BYTES];
                        bytes[..XMM_BYTES]
                            .copy_from_slice(&self.read_known_packed::<XMM_BYTES>(address)?);
                        Ok(bytes)
                    }
                    VectorWidth::W256 => self.read_known_packed::<YMM_BYTES>(address),
                }
            }
        }
    }

    fn read_packed_low64(&self, source: PackedLocation) -> Result<[u8; YMM_BYTES], EvalError> {
        let low = match source {
            PackedLocation::Register { register } => {
                (self.read_scalar(register, u128::from(u64::MAX))? as u64).to_le_bytes()
            }
            PackedLocation::Memory { address } => {
                self.read_known_packed::<8>(self.address(address)?)?
            }
        };
        let mut bytes = [0; YMM_BYTES];
        bytes[..8].copy_from_slice(&low);
        Ok(bytes)
    }

    fn write_packed<const N: usize>(
        &mut self,
        address: u64,
        bytes: [u8; N],
        known: [u8; N],
    ) -> Result<(), EvalError> {
        let cells = self.packed_memory::<N>(address, true)?;
        self.write_packed_cells(address, cells, bytes, known)
    }

    fn write_packed_cells<const N: usize>(
        &mut self,
        address: u64,
        cells: [(usize, usize); N],
        bytes: [u8; N],
        known: [u8; N],
    ) -> Result<(), EvalError> {
        if cells
            .iter()
            .zip(known)
            .any(|(&(index, _), known)| known != u8::MAX && self.memory[index].origins.is_none())
        {
            return Err(EvalError::InvalidOperand);
        }
        self.record_memory_write(
            address,
            bytes
                .into_iter()
                .zip(known)
                .map(|(byte, known)| (known == u8::MAX).then_some(byte)),
        )?;
        let written = self.writer.map_or(ByteOrigin::Seed, ByteOrigin::Written);
        for (byte, (index, offset)) in cells.into_iter().enumerate() {
            let region = &mut self.memory[index];
            region.bytes[offset] = bytes[byte];
            if let Some(origins) = &mut region.origins {
                origins[offset] = if known[byte] == u8::MAX {
                    written
                } else {
                    ByteOrigin::Unknown
                };
            }
        }
        Ok(())
    }

    fn store_converted_f16<const N: usize>(
        &mut self,
        va: u64,
        address: Address,
        bytes: [u8; YMM_BYTES],
        exceptions: u16,
    ) -> Result<(), EvalError> {
        // An inaccessible destination faults before the SIMD exception and before any write.
        let address = self.address(address)?;
        let cells = self.packed_memory::<N>(address, true)?;
        self.raise_mxcsr(va, exceptions)?;
        self.write_packed_cells(
            address,
            cells,
            std::array::from_fn(|i| bytes[i]),
            [u8::MAX; N],
        )
    }

    fn load_xmm(&mut self, destination: Xmm, address: u64) -> Result<(), EvalError> {
        let (bytes, known) = self.read_packed::<XMM_BYTES>(address)?;
        self.xmm[destination as usize] = u128::from_le_bytes(bytes);
        self.xmm_initialized[destination as usize] = u128::from_le_bytes(known);
        Ok(())
    }

    fn load_ymm(&mut self, destination: Xmm, address: u64) -> Result<(), EvalError> {
        let (bytes, known) = self.read_packed::<YMM_BYTES>(address)?;
        let [lower, upper] = unpack_ymm(bytes);
        let [lower_known, upper_known] = unpack_ymm(known);
        self.xmm[destination as usize] = lower;
        self.xmm_initialized[destination as usize] = lower_known;
        self.set_ymm_upper(destination, upper, upper_known);
        Ok(())
    }

    fn store_xmm(&mut self, address: u64, source: Xmm) -> Result<(), EvalError> {
        let known = if self.strict {
            self.xmm_initialized[source as usize].to_le_bytes()
        } else {
            [u8::MAX; XMM_BYTES]
        };
        self.write_packed(address, self.xmm(source).to_le_bytes(), known)
    }

    fn store_ymm(&mut self, address: u64, source: Xmm) -> Result<(), EvalError> {
        let known = if self.strict {
            pack_ymm([
                self.xmm_initialized[source as usize],
                self.ymm_upper_initialized[source as usize],
            ])
        } else {
            [u8::MAX; YMM_BYTES]
        };
        self.write_packed(address, pack_ymm(self.ymm(source)), known)
    }

    pub(crate) fn address(&self, address: Address) -> Result<u64, EvalError> {
        if !matches!(address.scale, 1 | 2 | 4 | 8) {
            return Err(EvalError::InvalidOperand);
        }
        let part = match address.width {
            AddressWidth::W32 => RegisterPart::Low32,
            AddressWidth::W64 => RegisterPart::Full64,
        };
        let component = |parent| self.read_register(Register { parent, part });
        let base = address.base.map(component).transpose()?.unwrap_or(0);
        let index = address.index.map(component).transpose()?.unwrap_or(0);
        let sum = base
            .wrapping_add(index.wrapping_mul(u64::from(address.scale)))
            .wrapping_add(address.displacement);
        Ok(match address.width {
            AddressWidth::W32 => sum & Width::W32.mask(),
            AddressWidth::W64 => sum,
        })
    }

    pub(super) fn read(&self, location: Location) -> Result<u64, EvalError> {
        match location {
            Location::Register { register } => self.read_register(register),
            Location::Memory { address, width } => self.read_memory(self.address(address)?, width),
        }
    }

    pub(crate) fn read_register(&self, register: Register) -> Result<u64, EvalError> {
        let offset = register_offset(register)?;
        let mask = register.part.width().mask();
        if (self.gpr_known[register.parent as usize] >> offset) & mask != mask {
            return Err(EvalError::UninitializedRegister(register));
        }
        Ok((self.register(register.parent) >> offset) & mask)
    }

    fn write_register(&mut self, register: Register, value: u64) -> Result<(), EvalError> {
        let offset = register_offset(register)?;
        let mask = register.part.width().mask();
        let value = match register.part {
            RegisterPart::Full64 | RegisterPart::Low32 => value & mask,
            _ => (self.register(register.parent) & !(mask << offset)) | ((value & mask) << offset),
        };
        let index = register.parent as usize;
        self.registers[index] = value;
        self.gpr_known[index] |= match register.part {
            RegisterPart::Full64 | RegisterPart::Low32 => u64::MAX,
            _ => mask << offset,
        };
        Ok(())
    }

    fn write(&mut self, location: Location, value: u64) -> Result<(), EvalError> {
        match location {
            Location::Register { register } => self.write_register(register, value),
            Location::Memory { address, width } => {
                self.write_memory(self.address(address)?, width, value)
            }
        }
    }

    fn write_unknown(&mut self, location: Location) -> Result<(), EvalError> {
        if !self.strict {
            return Err(EvalError::InvalidOperand);
        }
        match location {
            Location::Register { register } => {
                self.write_register(register, 0)?;
                let offset = register_offset(register)?;
                let mask = register.part.width().mask() << offset;
                self.gpr_known[register.parent as usize] &= !mask;
            }
            Location::Memory { address, width } => {
                let va = self.address(address)?;
                self.write_unknown_memory(va, width)?;
            }
        }
        Ok(())
    }

    fn write_unknown_memory(&mut self, va: u64, width: Width) -> Result<(), EvalError> {
        let count = (width.bits() / 8) as usize;
        let (index, offset) = self.region(va, count, true)?;
        if self.memory[index].origins.is_none() {
            return Err(EvalError::InvalidOperand);
        }
        self.record_memory_write(va, std::iter::repeat_n(None, count))?;
        let origins = self.memory[index]
            .origins
            .as_mut()
            .expect("the destination has provenance");
        origins[offset..offset + count].fill(ByteOrigin::Unknown);
        Ok(())
    }

    fn release_call_stack(&mut self, rsp: u64) -> Result<(), EvalError> {
        let (index, offset) = self.region(rsp, 8, true)?;
        let origins = self.memory[index]
            .origins
            .as_mut()
            .ok_or(EvalError::InvalidOperand)?;
        // Bytes below the caller's restored RSP are outside its live frame.
        origins[..offset + 8].fill(ByteOrigin::Unknown);
        Ok(())
    }

    fn value(&self, value: Value) -> Result<u64, EvalError> {
        match value {
            Value::Read { location } => self.read(location),
            Value::Immediate { width, bits } => Ok(bits & width.mask()),
        }
    }

    pub(crate) fn alu(
        &mut self,
        operator: Alu,
        flags: FlagEffects,
        width: Width,
        a: u64,
        b: u64,
    ) -> Result<u64, EvalError> {
        let mask = width.mask();
        let sign = 1 << (width.bits() - 1);
        let (result, carry, overflow) = match operator {
            Alu::Add => {
                let result = a.wrapping_add(b) & mask;
                (result, a > mask - b, (!(a ^ b) & (a ^ result)) & sign != 0)
            }
            Alu::Subtract => {
                let result = a.wrapping_sub(b) & mask;
                (result, a < b, ((a ^ b) & (a ^ result)) & sign != 0)
            }
            Alu::And => (a & b, false, false),
            Alu::Or => (a | b, false, false),
            Alu::Xor => (a ^ b, false, false),
        };
        let arithmetic = matches!(operator, Alu::Add | Alu::Subtract);
        if arithmetic == (flags == FlagEffects::Logical) {
            return Err(EvalError::InvalidOperand);
        }
        if flags != FlagEffects::PreserveCarry {
            self.flags.carry = Some(carry);
        }
        self.flags.overflow = Some(overflow);
        self.flags.zero = Some(result == 0);
        self.flags.sign = Some(result & sign != 0);
        self.flags.parity = Some((result as u8).count_ones().is_multiple_of(2));
        self.flags.auxiliary = arithmetic.then_some((a ^ b ^ result) & 0x10 != 0);
        Ok(result)
    }

    pub(super) fn apply_setup(&mut self, operation: &Operation) -> Result<(), EvalError> {
        match *operation {
            Operation::Nop => Ok(()),
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                let source_bits = source.width().bits();
                let destination_bits = destination.width().bits();
                if !match extend {
                    Extend::None => source_bits == destination_bits,
                    Extend::Zero | Extend::Sign => source_bits < destination_bits,
                } {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = match self.value(source) {
                    Ok(bits) => bits,
                    Err(EvalError::UninitializedRegister(_))
                        if matches!(
                            source,
                            Value::Read {
                                location: Location::Register { .. }
                            }
                        ) =>
                    {
                        return self.write_unknown(destination);
                    }
                    Err(EvalError::UninitializedMemory(_)) => {
                        return self.write_unknown(destination);
                    }
                    Err(error) => return Err(error),
                };
                let value = match extend {
                    Extend::None | Extend::Zero => bits,
                    Extend::Sign => signed(bits, source.width()) as u64,
                };
                self.write(destination, value)
            }
            Operation::Address {
                destination,
                address,
            } => self.write_register(destination, self.address(address)?),
            Operation::Update {
                destination,
                operator,
                source,
                flags,
            } => {
                let width = destination.width();
                if width != source.width() {
                    return Err(EvalError::InvalidOperand);
                }
                let (left, right) = self.alu_values(
                    operator,
                    Value::Read {
                        location: destination,
                    },
                    source,
                )?;
                let result = self.alu(operator, flags, width, left, right)?;
                self.write(destination, result)
            }
            _ => Err(EvalError::InvalidOperand),
        }
    }

    pub(crate) fn apply_ast_effect(
        &mut self,
        source: Source,
        operation: &Operation,
        cancel: Cancellation<'_>,
    ) -> Result<(), EvalError> {
        let previous_writer = self.writer.replace(source);
        let result = match operation {
            integer_effects!() => self.integer_effect(source.va, operation, cancel),
            vector_effects!() => self.vector_effect(source.va, operation),
            _ => Err(EvalError::Unsupported(source.va)),
        };
        self.writer = previous_writer;
        result
    }

    fn apply_comparison(
        &mut self,
        left: Value,
        operator: Alu,
        right: Value,
        flags: FlagEffects,
    ) -> Result<(), EvalError> {
        if left.width() != right.width() {
            return Err(EvalError::InvalidOperand);
        }
        let (a, b) = self.alu_values(operator, left, right)?;
        self.alu(operator, flags, left.width(), a, b)?;
        Ok(())
    }

    fn alu_values(
        &self,
        operator: Alu,
        left: Value,
        right: Value,
    ) -> Result<(u64, u64), EvalError> {
        if matches!(operator, Alu::Xor | Alu::Subtract)
            && left == right
            && let Value::Read {
                location: Location::Register { register },
            } = left
        {
            register_offset(register)?;
            return Ok((0, 0));
        }
        Ok((self.value(left)?, self.value(right)?))
    }

    fn push_register(&mut self, source: Register) -> Result<(), EvalError> {
        if source.part != RegisterPart::Full64 {
            return Err(EvalError::InvalidOperand);
        }
        let rsp = self.known_register(Gpr::Rsp)?.wrapping_sub(8);
        match self.known_register(source.parent) {
            Ok(value) => self.write_memory(rsp, Width::W64, value)?,
            Err(EvalError::UninitializedRegister(_)) => {
                self.write_unknown_memory(rsp, Width::W64)?
            }
            Err(error) => return Err(error),
        }
        self.set_register(Gpr::Rsp, rsp);
        Ok(())
    }

    fn pop_register(&mut self, destination: Register) -> Result<(), EvalError> {
        if destination.part != RegisterPart::Full64 {
            return Err(EvalError::InvalidOperand);
        }
        let rsp = self.known_register(Gpr::Rsp)?;
        let value = self.read_memory(rsp, Width::W64);
        self.set_register(Gpr::Rsp, rsp.wrapping_add(8));
        match value {
            Ok(value) => self.write_register(destination, value),
            Err(EvalError::UninitializedMemory(_)) => self.write_unknown(Location::Register {
                register: destination,
            }),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn return_slot(&self) -> Result<ReturnSlot, EvalError> {
        let rsp = self.known_register(Gpr::Rsp)?;
        let va = self.read_memory_with_seed(rsp, Width::W64, true)?;
        Ok(ReturnSlot { rsp, va })
    }

    fn checked_return(
        &self,
        expected: Option<ReturnSlot>,
        ip: u64,
    ) -> Result<ReturnSlot, EvalError> {
        let rsp = self.known_register(Gpr::Rsp)?;
        let expected = expected
            .filter(|slot| slot.rsp == rsp)
            .ok_or(EvalError::ReturnFrame(ip))?;
        if self.read_memory_with_seed(rsp, Width::W64, true)? != expected.va {
            return Err(EvalError::ReturnFrame(ip));
        }
        Ok(expected)
    }

    fn finish_root_return(&mut self, slot: ReturnSlot, stack_adjust: u16) {
        self.set_register(Gpr::Rsp, slot.rsp.wrapping_add(8 + u64::from(stack_adjust)));
    }

    pub(crate) fn complete_root_return(
        &mut self,
        expected: Option<ReturnSlot>,
        ip: u64,
        stack_adjust: u16,
    ) -> Result<u64, EvalError> {
        let slot = self.checked_return(expected, ip)?;
        self.finish_root_return(slot, stack_adjust);
        Ok(slot.va)
    }

    pub(crate) fn resolve_call_target(&self, target: Target) -> Result<u64, EvalError> {
        match target {
            Target::Direct { va } => Ok(va),
            Target::Indirect { location } => self.read(location),
        }
    }

    pub(crate) fn resolve_switch(
        &self,
        table: &crate::switches::JumpTable,
        destination: Location,
        captured: Option<u64>,
    ) -> Result<SwitchOutcome, EvalError> {
        let source_va = table.dispatch_va;
        let target_va = self.read(destination)?;
        let index = if table.selector_va().is_some() {
            captured
        } else {
            Some(self.read_register(table.selector)?)
        };
        let invalid = || EvalError::UnverifiedSwitchTarget {
            source_va,
            target_va,
        };
        let index = index
            .and_then(|index| u32::try_from(index).ok())
            .ok_or_else(invalid)?;
        let case = table
            .cases
            .binary_search_by_key(&index, |case| case.index)
            .map(|case| &table.cases[case])
            .map_err(|_| invalid())?;
        if let Some(remap) = &case.remap {
            let width = remap.width().ok_or(EvalError::InvalidOperand)?;
            let actual = self.read_memory(remap.entry_va, width)?;
            if actual != u64::from(remap.slot) {
                return Err(EvalError::UnverifiedSwitchRemap {
                    source_va,
                    entry_va: remap.entry_va,
                    expected: remap.slot,
                    actual,
                });
            }
        }
        if case.target_va != target_va {
            return Err(invalid());
        }
        Ok(SwitchOutcome {
            source_va,
            case_index: index,
            remapped_slot: case.remap.as_ref().map(|entry| entry.slot),
            target_va,
        })
    }

    pub(crate) fn external_call(
        &mut self,
        source: Source,
        target: u64,
        options: ExternalCalls,
        index: usize,
    ) -> CallEvent {
        self.external_call_with_stack_bias(source, target, options, index, 0)
    }

    pub(crate) fn external_tail_call(
        &mut self,
        source: Source,
        target: u64,
        options: ExternalCalls,
        index: usize,
        return_slot: Option<ReturnSlot>,
    ) -> Result<CallEvent, EvalError> {
        self.checked_return(return_slot, source.va)?;
        // RSP already points to the caller's return address.
        Ok(self.external_call_with_stack_bias(source, target, options, index, 8))
    }

    fn external_call_with_stack_bias(
        &mut self,
        source: Source,
        target: u64,
        options: ExternalCalls,
        index: usize,
        stack_bias: u64,
    ) -> CallEvent {
        let arguments = frame::ARG_REGS.map(|register| self.known_register(register).ok());
        let xmm_arguments = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3].map(|register| {
            let known = self.xmm_known(register);
            XmmArgument {
                bits: self.xmm(register) & known,
                known,
            }
        });
        let rsp = self.known_register(Gpr::Rsp).ok();
        let home = rsp.and_then(|rsp| rsp.checked_add(stack_bias));
        let stack_arguments: Vec<_> = (0..u64::from(options.stack_arguments))
            .map(|index| {
                let va = home?.checked_add(frame::WIN64_HOME_BYTES as u64 + index * 8)?;
                self.read_memory_with_seed(va, Width::W64, true).ok()
            })
            .collect();
        // Keep the synthesized state independent of instruction addresses so
        // moving an equivalent call within the code does not change its results.
        let mut state = options.seed.wrapping_add((index as u64).rotate_left(32));
        self.perturb_external_memory(
            home,
            arguments
                .into_iter()
                .chain(stack_arguments.iter().copied())
                .flatten(),
            state,
        );
        let mut next = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            mix_call_state(state)
        };
        for register in frame::VOLATILE_REGS {
            self.set_register(register, next());
        }
        for register in Xmm::ALL {
            let index = register as usize;
            let mut bits = std::array::from_fn(|_| u128::from(next()) | (u128::from(next()) << 64));
            let mut known = [u128::MAX; 4];
            if (6..16).contains(&index) {
                bits[0] = self.xmm[index];
                known[0] = self.xmm_initialized[index];
            }
            self.write_zmm(register, bits, known);
        }
        for register in MaskRegister::ALL {
            self.set_mask(register, next());
        }
        self.flags = Flags::default();
        let direction_flag = self.direction_flag.take();
        CallEvent {
            source,
            target,
            direction_flag,
            arguments,
            xmm_arguments,
            stack_arguments,
        }
    }

    fn perturb_external_memory(
        &mut self,
        home: Option<u64>,
        arguments: impl Iterator<Item = u64>,
        seed: u64,
    ) {
        let Some(return_rsp) = self.external_memory_return_slot else {
            return;
        };
        let mut affected = BTreeSet::new();
        let windows = arguments
            .map(|address| (address, 8))
            .chain(home.map(|address| (address, frame::WIN64_HOME_BYTES as usize)));
        for (address, len) in windows {
            let Ok((region, start)) = self.region(address, 1, true) else {
                continue;
            };
            let end = self.memory[region].bytes.len().min(start + len);
            affected.extend((start..end).map(|offset| (region, offset)));
        }
        // Perturb each initialized byte at most once. These are synthetic call
        // effects, so keep byte definedness and the instruction write trace.
        for (index, offset) in affected {
            let region = &mut self.memory[index];
            let address = region.base + offset as u64;
            if address.wrapping_sub(return_rsp) < 8
                || region
                    .origins
                    .as_ref()
                    .is_some_and(|origins| origins[offset] == ByteOrigin::Unknown)
            {
                continue;
            }
            let mask = mix_call_state(seed ^ address) as u8 | 1;
            region.bytes[offset] ^= mask;
        }
    }

    /// Model a callee entry with its saved return address at the initial RSP.
    /// The model stops on the matching near return. Calls and indirect jumps
    /// without a verified switch case stop with an error. General-purpose
    /// registers default to zero.
    pub fn run(self, function: &Function, max_steps: u32) -> Result<Execution, EvalError> {
        self.execute(
            function,
            max_steps,
            None,
            RunHooks::legacy(),
            Cancellation::NEVER,
        )
        .map(|outcome| outcome.legacy().0)
    }

    /// Run from an optional interior instruction with bounded model state and
    /// report the stop without executing an unverified transfer.
    pub(crate) fn run_with_hooks(
        self,
        function: &Function,
        max_steps: u32,
        options: RunOptions<'_>,
        observer: Option<&mut StepObserver<'_>>,
        cancel: Cancellation<'_>,
    ) -> Result<RunOutcome, EvalError> {
        self.execute(
            function,
            max_steps,
            None,
            RunHooks {
                options,
                observer,
                frame_required: false,
            },
            cancel,
        )
    }

    #[cfg(test)]
    pub(super) fn run_to_first_call(
        self,
        function: &Function,
        max_steps: u32,
        cancel: Cancellation<'_>,
    ) -> Result<(Execution, Option<Source>), EvalError> {
        self.run_to_calls(function, [], max_steps, &mut |_, _| {}, cancel)
    }

    pub(crate) fn run_to_calls<'a>(
        self,
        function: &'a Function,
        helpers: impl IntoIterator<Item = &'a Function>,
        max_steps: u32,
        observe: &mut dyn FnMut(CallVisit, &Machine),
        cancel: Cancellation<'_>,
    ) -> Result<(Execution, Option<Source>), EvalError> {
        let mut indexed = BTreeMap::new();
        for helper in helpers {
            cancel.check().map_err(|_| EvalError::Cancelled)?;
            indexed.insert(helper.entry_va, IndexedFunction::new(helper)?);
        }
        self.execute(
            function,
            max_steps,
            Some(CallModel {
                helpers: indexed,
                observe,
            }),
            RunHooks::legacy(),
            cancel,
        )
        .map(RunOutcome::legacy)
    }

    fn execute(
        mut self,
        function: &Function,
        max_steps: u32,
        calls: Option<CallModel<'_, '_>>,
        mut hooks: RunHooks<'_, '_, '_>,
        cancel: Cancellation<'_>,
    ) -> Result<RunOutcome, EvalError> {
        self.reset_repeat_budget();
        let root = IndexedFunction::new(function)?;
        let (helpers, mut observe) = calls
            .map(|model| (model.helpers, Some(model.observe)))
            .unwrap_or_default();
        let mut ip = hooks.options.start_va.unwrap_or(root.function.entry_va);
        let mut trace = RunTrace::default();
        if hooks
            .options
            .external_calls
            .is_some_and(|calls| calls.stack_arguments > MAX_CALL_STACK_ARGUMENTS)
        {
            return Err(EvalError::CallArgumentsBudget);
        }
        if hooks.options.stop_vas.is_some_and(|vas| vas.contains(&ip)) {
            cancel.check().map_err(|_| EvalError::Cancelled)?;
            let slot = self.return_slot().ok();
            return Ok(trace.finish(self, 0, ip, StopKind::ReachedVa, slot));
        }
        if max_steps == 0 {
            return Err(EvalError::StepBudget(ip));
        }
        let return_slot = if hooks.frame_required {
            Some(self.return_slot()?)
        } else {
            self.return_slot().ok()
        };
        let mut current = ActiveFrame {
            code: &root,
            return_slot,
            selectors: BTreeMap::new(),
        };
        let mut callers = Vec::<ActiveFrame<'_>>::new();
        let mut visits = 0;
        for step in 1..=max_steps.min(MAX_STEPS) {
            if cancel.check().is_err() {
                return Err(EvalError::Cancelled);
            }
            let function = current.code.function;
            let instruction = current
                .code
                .instructions
                .get(&ip)
                .ok_or(EvalError::MissingInstruction(ip))?;
            self.writer = Some(instruction.source);
            let mut next_ip = instruction
                .source
                .next_va()
                .ok_or(EvalError::InstructionSpan(ip))?;
            let mut returned = false;
            if let Some(&(dispatch, register)) = current.code.captures.get(&ip) {
                current
                    .selectors
                    .insert(dispatch, self.read(Location::Register { register })?);
            }
            let modeled_tail = hooks
                .options
                .external_tail_calls
                .and_then(|sites| sites.get(&ip))
                .copied();
            match &instruction.operation {
                integer_effects!() => self.integer_effect(ip, &instruction.operation, cancel)?,
                vector_effects!() => self.vector_effect(ip, &instruction.operation)?,
                Operation::Jump { target }
                    if modeled_tail.is_some()
                        && function.indirect_target(ip).is_none()
                        && function.jump_table(ip).is_none()
                        && function
                            .shortcut_reads
                            .binary_search_by_key(&ip, |check| check.jump_va)
                            .is_err() =>
                {
                    let expected = modeled_tail.expect("modeled tail guard");
                    let options = hooks
                        .options
                        .external_calls
                        .ok_or(EvalError::Unsupported(ip))?;
                    let target = self.resolve_call_target(*target)?;
                    if target != expected
                        || current.code.contains_address(target)
                        || !callers.is_empty()
                    {
                        return Err(EvalError::UnverifiedIndirectTarget {
                            source_va: ip,
                            target_va: target,
                            expected,
                        });
                    }
                    if visits == MAX_CALL_VISITS {
                        return Err(EvalError::CallBudget(ip));
                    }
                    let slot = current.return_slot;
                    trace.calls.push(self.external_tail_call(
                        instruction.source,
                        target,
                        options,
                        trace.calls.len(),
                        slot,
                    )?);
                    self.complete_root_return(slot, ip, 0)?;
                    returned = true;
                }
                Operation::Jump {
                    target: Target::Direct { va },
                } => {
                    if let Ok(index) = function
                        .shortcut_reads
                        .binary_search_by_key(&ip, |check| check.jump_va)
                    {
                        for check in &function.shortcut_reads[index].reads {
                            let actual = self.read_memory(check.va, check.width)?;
                            if actual != check.bits {
                                return Err(EvalError::ChangedShortcutRead {
                                    jump_va: ip,
                                    va: check.va,
                                    expected: check.bits,
                                    actual,
                                });
                            }
                        }
                    }
                    next_ip = *va;
                }
                Operation::Jump {
                    target: Target::Indirect { location },
                } => {
                    if let Some(proof) = function.indirect_target(ip) {
                        let target_va = self.read(*location)?;
                        if target_va != proof.target_va {
                            return Err(EvalError::UnverifiedIndirectTarget {
                                source_va: ip,
                                target_va,
                                expected: proof.target_va,
                            });
                        }
                        next_ip = target_va;
                    } else if let Some(table) = function.jump_table(ip) {
                        let outcome =
                            self.resolve_switch(table, *location, current.selectors.remove(&ip))?;
                        next_ip = outcome.target_va;
                        trace.switches.push(outcome);
                    } else if hooks.options.stop_on_indirect {
                        let target = self.read(*location).ok();
                        return Ok(trace.finish(
                            self,
                            step - 1,
                            ip,
                            StopKind::Indirect { target },
                            current.return_slot,
                        ));
                    } else {
                        return Err(EvalError::Unsupported(ip));
                    }
                }
                Operation::Branch {
                    condition,
                    target_va,
                    fallthrough_va,
                } => {
                    if *fallthrough_va != next_ip {
                        return Err(EvalError::InstructionSpan(ip));
                    }
                    let taken = self.flags.test(*condition)?;
                    if taken {
                        next_ip = *target_va;
                    }
                    trace.branches.push(BranchOutcome {
                        source_va: ip,
                        taken,
                        next_va: next_ip,
                    });
                }
                Operation::Return { stack_adjust } => {
                    let slot = match self.checked_return(current.return_slot, ip) {
                        Ok(slot) => slot,
                        Err(_) if hooks.options.stop_on_indirect => {
                            let target = self.return_slot().ok().map(|slot| slot.va);
                            return Ok(trace.finish(
                                self,
                                step - 1,
                                ip,
                                StopKind::Indirect { target },
                                current.return_slot,
                            ));
                        }
                        Err(error) => return Err(error),
                    };
                    if let Some(caller) = callers.pop() {
                        if *stack_adjust != 0 {
                            return Err(EvalError::ReturnFrame(ip));
                        }
                        self.release_call_stack(slot.rsp)?;
                        self.set_register(Gpr::Rsp, slot.rsp + 8);
                        next_ip = slot.va;
                        current = caller;
                    } else {
                        self.finish_root_return(slot, *stack_adjust);
                        returned = true;
                    }
                }
                Operation::Call { target, return_va } => {
                    let external = hooks.options.external_calls;
                    if observe.is_none() && external.is_none() {
                        if hooks.options.stop_on_indirect
                            && let Target::Indirect { location } = *target
                        {
                            let target = self.read(location).ok();
                            return Ok(trace.finish(
                                self,
                                step - 1,
                                ip,
                                StopKind::Indirect { target },
                                current.return_slot,
                            ));
                        }
                        return Err(EvalError::Unsupported(ip));
                    }
                    if *return_va != next_ip {
                        return Err(EvalError::InstructionSpan(ip));
                    }
                    if visits == MAX_CALL_VISITS {
                        return Err(EvalError::CallBudget(ip));
                    }
                    visits += 1;
                    if let Some(observe) = &mut observe {
                        observe(
                            CallVisit {
                                caller: function.entry_va,
                                source: instruction.source,
                                steps: step - 1,
                            },
                            &self,
                        );
                    }
                    let helper = match target {
                        Target::Direct { va } => helpers.get(va),
                        Target::Indirect { .. } => None,
                    };
                    if let Some(code) = helper {
                        let entry = code.function.entry_va;
                        if callers.len() == MAX_CALL_DEPTH
                            || entry == function.entry_va
                            || callers
                                .iter()
                                .any(|frame| frame.code.function.entry_va == entry)
                        {
                            return Err(EvalError::CallBudget(ip));
                        }
                        let rsp = self
                            .known_register(Gpr::Rsp)?
                            .checked_sub(8)
                            .ok_or(EvalError::ReturnFrame(ip))?;
                        self.writer = None;
                        self.write_memory(rsp, Width::W64, *return_va)?;
                        self.set_register(Gpr::Rsp, rsp);
                        callers.push(current);
                        current = ActiveFrame {
                            code,
                            return_slot: Some(ReturnSlot {
                                rsp,
                                va: *return_va,
                            }),
                            selectors: BTreeMap::new(),
                        };
                        next_ip = entry;
                    } else if let Some(options) = external {
                        let target_va = match self.resolve_call_target(*target) {
                            Ok(va) => va,
                            Err(_) if hooks.options.stop_on_indirect => {
                                return Ok(trace.finish(
                                    self,
                                    step - 1,
                                    ip,
                                    StopKind::Indirect { target: None },
                                    current.return_slot,
                                ));
                            }
                            Err(error) => return Err(error),
                        };
                        if matches!(target, Target::Indirect { .. })
                            && let Some(proof) = function.indirect_target(ip)
                            && proof.kind == crate::indirect::Kind::Call
                            && target_va != proof.target_va
                        {
                            return Err(EvalError::UnverifiedIndirectTarget {
                                source_va: ip,
                                target_va,
                                expected: proof.target_va,
                            });
                        }
                        if target_va == *return_va || current.code.contains_address(target_va) {
                            return Err(EvalError::Unsupported(ip));
                        }
                        let event = self.external_call(
                            instruction.source,
                            target_va,
                            options,
                            trace.calls.len(),
                        );
                        trace.calls.push(event);
                    } else {
                        return Ok(trace.finish(
                            self,
                            step - 1,
                            ip,
                            StopKind::UnmodeledCall(instruction.source),
                            current.return_slot,
                        ));
                    }
                }
                Operation::Unknown { .. } => return Err(EvalError::Unsupported(ip)),
            }
            let interrupted = hooks.observer.as_mut().is_some_and(|observer| {
                observer(StepEvent {
                    step,
                    source: instruction.source,
                    machine: &self,
                })
                .is_break()
            });
            if returned {
                return Ok(trace.finish(self, step, ip, StopKind::Returned, current.return_slot));
            }
            if interrupted {
                return Ok(trace.finish(self, step, ip, StopKind::Observer, current.return_slot));
            }
            ip = next_ip;
            if hooks.options.stop_vas.is_some_and(|vas| vas.contains(&ip)) {
                return Ok(trace.finish(self, step, ip, StopKind::ReachedVa, current.return_slot));
            }
        }
        Err(EvalError::StepBudget(ip))
    }
}

fn index_instructions(function: &Function) -> Result<BTreeMap<u64, &Instruction>, EvalError> {
    if !supports_schema(function.schema_version) {
        return Err(EvalError::Schema(function.schema_version));
    }
    if function.instructions.len() > MAX_INSTRUCTION_COUNT as usize {
        return Err(EvalError::InstructionBudget);
    }
    let mut remaining = crate::switches::MAX_CASES_PER_REQUEST;
    for table in &function.jump_tables {
        if table.cases.is_empty()
            || table.cases.len() > crate::switches::MAX_CASES
            || table.cases.len() > remaining
            || table
                .cases
                .windows(2)
                .any(|pair| pair[0].index >= pair[1].index)
            || table.cases.iter().any(|case| {
                case.remap.as_ref().is_some_and(|remap| {
                    remap.slot as usize >= crate::switches::MAX_CASES || remap.width().is_none()
                })
            })
        {
            return Err(EvalError::InvalidOperand);
        }
        remaining -= table.cases.len();
    }
    let mut instructions = BTreeMap::new();
    for instruction in &function.instructions {
        let address = instruction.source.va;
        if instructions.insert(address, instruction).is_some() {
            return Err(EvalError::InstructionSpan(address));
        }
    }
    let mut previous_end = 0;
    for instruction in instructions.values() {
        if instruction.source.va < previous_end || !(1..=15).contains(&instruction.source.byte_len)
        {
            return Err(EvalError::InstructionSpan(instruction.source.va));
        }
        previous_end = instruction
            .source
            .next_va()
            .ok_or(EvalError::InstructionSpan(instruction.source.va))?;
    }
    if function.shortcut_reads.len() > instructions.len() {
        return Err(EvalError::InvalidOperand);
    }
    let mut previous_jump = None;
    for requirements in &function.shortcut_reads {
        if previous_jump.is_some_and(|previous| previous >= requirements.jump_va)
            || !matches!(
                instructions
                    .get(&requirements.jump_va)
                    .map(|i| &i.operation),
                Some(Operation::Jump {
                    target: Target::Direct { .. }
                })
            )
            || !(1..=2).contains(&requirements.reads.len())
            || requirements
                .reads
                .iter()
                .any(|read| read.bits & !read.width.mask() != 0)
        {
            return Err(EvalError::InvalidOperand);
        }
        previous_jump = Some(requirements.jump_va);
    }
    Ok(instructions)
}

fn register_offset(register: Register) -> Result<u32, EvalError> {
    match register.part {
        RegisterPart::High8
            if matches!(register.parent, Gpr::Rax | Gpr::Rbx | Gpr::Rcx | Gpr::Rdx) =>
        {
            Ok(8)
        }
        RegisterPart::High8 => Err(EvalError::InvalidOperand),
        _ => Ok(0),
    }
}

fn signed(bits: u64, width: Width) -> i64 {
    let shift = 64 - width.bits();
    ((bits << shift) as i64) >> shift
}

pub(super) fn sign_extension_half(width: Width, low: u64) -> u64 {
    if signed(low, width) < 0 {
        width.mask()
    } else {
        0
    }
}

pub(super) fn wide_product(
    width: Width,
    left: u64,
    right: u64,
    is_signed: bool,
) -> (u64, u64, Flags) {
    let mask = width.mask();
    let product = if is_signed {
        (i128::from(signed(left, width)) * i128::from(signed(right, width))) as u128
    } else {
        u128::from(left & mask) * u128::from(right & mask)
    };
    let low = product as u64 & mask;
    let high = (product >> width.bits()) as u64 & mask;
    let expected_high = if is_signed {
        sign_extension_half(width, low)
    } else {
        0
    };
    let overflow = Some(high != expected_high);
    (
        low,
        high,
        Flags {
            carry: overflow,
            overflow,
            ..Flags::default()
        },
    )
}

pub(super) fn signed_division(
    width: Width,
    low: u64,
    high: u64,
    divisor: u64,
    va: u64,
) -> Result<(u64, u64), EvalError> {
    let bits = width.bits();
    let mask = width.mask();
    let joined = (u128::from(high & mask) << bits) | u128::from(low & mask);
    let shift = 128 - 2 * bits;
    let dividend = ((joined << shift) as i128) >> shift;
    let divisor = i128::from(signed(divisor, width));
    if divisor == 0 {
        return Err(EvalError::DivideByZero(va));
    }
    let quotient = dividend
        .checked_div(divisor)
        .ok_or(EvalError::DivideOverflow(va))?;
    let limit = 1_i128 << (bits - 1);
    if !(-limit..limit).contains(&quotient) {
        return Err(EvalError::DivideOverflow(va));
    }
    let remainder = dividend % divisor;
    Ok((quotient as u64 & mask, remainder as u64 & mask))
}

pub(super) fn unsigned_division(
    width: Width,
    low: u64,
    high: u64,
    divisor: u64,
    va: u64,
) -> Result<(u64, u64), EvalError> {
    let mask = width.mask();
    let dividend = (u128::from(high & mask) << width.bits()) | u128::from(low & mask);
    let divisor = u128::from(divisor & mask);
    let quotient = dividend
        .checked_div(divisor)
        .ok_or(EvalError::DivideByZero(va))?;
    if quotient > u128::from(mask) {
        return Err(EvalError::DivideOverflow(va));
    }
    Ok((quotient as u64, (dividend % divisor) as u64))
}

pub(crate) fn constant_alu(
    operator: Alu,
    effects: FlagEffects,
    width: Width,
    left: u64,
    right: u64,
) -> Result<(u64, Flags), EvalError> {
    let mut model = Machine::default();
    let value = model.alu(
        operator,
        effects,
        width,
        left & width.mask(),
        right & width.mask(),
    )?;
    Ok((value, model.flags))
}

impl Flags {
    pub(crate) fn test(self, condition: Condition) -> Result<bool, EvalError> {
        let flag = |value: Option<bool>, name| value.ok_or(EvalError::UndefinedFlag(name));
        let cf = || flag(self.carry, "CF");
        let pf = || flag(self.parity, "PF");
        let zf = || flag(self.zero, "ZF");
        let sf = || flag(self.sign, "SF");
        let of = || flag(self.overflow, "OF");
        Ok(match condition {
            Condition::Overflow => of()?,
            Condition::NoOverflow => !of()?,
            Condition::Below => cf()?,
            Condition::AboveOrEqual => !cf()?,
            Condition::Equal => zf()?,
            Condition::NotEqual => !zf()?,
            Condition::BelowOrEqual => cf()? || zf()?,
            Condition::Above => !cf()? && !zf()?,
            Condition::Sign => sf()?,
            Condition::NoSign => !sf()?,
            Condition::Parity => pf()?,
            Condition::NoParity => !pf()?,
            Condition::Less => sf()? != of()?,
            Condition::GreaterOrEqual => sf()? == of()?,
            Condition::LessOrEqual => zf()? || sf()? != of()?,
            Condition::Greater => !zf()? && sf()? == of()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;
    use crate::disasm::disassemble_linear;

    #[test]
    fn memory_write_trace_records_packed_and_unknown_stores_but_excludes_faults() {
        let mut machine = Machine::strict().with_memory_write_trace();
        machine.map_stack(0x1000, 32, 0x1018, 0x1234).unwrap();
        machine.map_memory(0x2000, vec![0; 2], true).unwrap();
        machine.map_memory(0x2002, vec![0; 2], true).unwrap();
        assert_eq!(machine.memory_writes(), Some([].as_slice()));
        let source = Source {
            va: 0x4000,
            rva: None,
            byte_len: 4,
        };
        machine.writer = Some(source);

        machine
            .write_packed(0x2000, [1, 2, 3, 4], [u8::MAX; 4])
            .unwrap();
        machine.write_unknown_memory(0x1010, Width::W16).unwrap();
        assert!(matches!(
            machine.write_packed(0x2002, [5, 6, 7, 8], [u8::MAX; 4]),
            Err(EvalError::Memory {
                address: 0x2002,
                ..
            })
        ));
        assert_eq!(machine.read_memory(0x2002, Width::W16), Ok(0x0403));
        assert_eq!(
            machine.memory_writes().unwrap(),
            [
                MemoryWrite {
                    source,
                    address: 0x2000,
                    bytes: vec![Some(1), Some(2), Some(3), Some(4)]
                },
                MemoryWrite {
                    source,
                    address: 0x1010,
                    bytes: vec![None; 2]
                },
            ]
        );
    }

    const ENTRY: u64 = 0x1400_01000;
    const SAVED_RETURN: u64 = 0x5000;
    const RSP: u64 = 0x2008;

    fn function(code: &[u8]) -> Function {
        let disassembly = disassemble_linear(code, ENTRY, 64);
        lift_function(
            Some(0x1400_00000),
            ENTRY,
            &disassembly,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap()
    }

    fn machine() -> Machine {
        let mut machine = Machine::default();
        let mut stack = vec![0; 0x30];
        stack[8..16].copy_from_slice(&SAVED_RETURN.to_le_bytes());
        machine.map_memory(0x2000, stack, true).unwrap();
        machine.set_register(Gpr::Rsp, RSP);
        machine
    }

    #[test]
    fn step_hook_matches_legacy_steps_and_observes_post_state() {
        let ir = function(&[0xb8, 7, 0, 0, 0, 0x90, 0xc3]); // mov eax, 7; nop; ret
        let legacy = machine().run(&ir, 3).unwrap();
        let mut observed = Vec::new();
        let mut observe = |event: StepEvent<'_>| {
            observed.push((
                event.step,
                event.source.va,
                event.machine.register(Gpr::Rax),
                event.machine.register(Gpr::Rsp),
            ));
            ControlFlow::Continue(())
        };
        let result = machine()
            .run_with_hooks(
                &ir,
                3,
                RunOptions::default(),
                Some(&mut observe),
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(result.stop, StopKind::Returned);
        assert_eq!(result.stop_va, ENTRY + 6);
        assert_eq!(result.return_address, Some(legacy.return_address));
        assert_eq!(result.steps, legacy.steps);
        assert_eq!(result.branches, legacy.branches);
        assert_eq!(
            observed,
            [
                (1, ENTRY, 7, RSP),
                (2, ENTRY + 5, 7, RSP),
                (3, ENTRY + 6, 7, RSP + 8),
            ]
        );
    }

    #[test]
    fn run_hooks_start_and_stop_at_interior_addresses() {
        let ir = function(&[0xb8, 7, 0, 0, 0, 0x90, 0xc3]); // mov eax, 7; nop; ret
        let stops = BTreeSet::from([ENTRY + 5]);
        let run = |start_va, max_steps| {
            Machine::strict()
                .run_with_hooks(
                    &ir,
                    max_steps,
                    RunOptions {
                        start_va,
                        stop_vas: Some(&stops),
                        ..RunOptions::default()
                    },
                    None,
                    Cancellation::NEVER,
                )
                .unwrap()
        };
        let stopped_on_arrival = run(None, 1);
        assert_eq!(stopped_on_arrival.steps, 1);
        assert_eq!(stopped_on_arrival.stop, StopKind::ReachedVa);
        assert_eq!(stopped_on_arrival.stop_va, ENTRY + 5);
        assert_eq!(stopped_on_arrival.machine.known_register(Gpr::Rax), Ok(7));
        let stopped_at_start = run(Some(ENTRY + 5), 0);
        assert_eq!(stopped_at_start.steps, 0);
        assert_eq!(stopped_at_start.stop, StopKind::ReachedVa);
        assert_eq!(stopped_at_start.stop_va, ENTRY + 5);

        let mut observe = |event: StepEvent<'_>| {
            assert_eq!(event.step, 1);
            assert_eq!(event.source.va, ENTRY + 5);
            ControlFlow::Break(())
        };
        let stopped_by_observer = Machine::strict()
            .run_with_hooks(
                &ir,
                2,
                RunOptions {
                    start_va: Some(ENTRY + 5),
                    ..RunOptions::default()
                },
                Some(&mut observe),
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(stopped_by_observer.stop, StopKind::Observer);
        assert_eq!(stopped_by_observer.stop_va, ENTRY + 5);
        assert!(matches!(
            stopped_by_observer.machine.known_register(Gpr::Rax),
            Err(EvalError::UninitializedRegister(_))
        ));
    }

    #[test]
    fn run_hooks_stop_before_unresolved_transfers_without_changing_stack() {
        let run = |input: Machine, bytes: &[u8]| {
            input
                .run_with_hooks(
                    &function(bytes),
                    3,
                    RunOptions {
                        stop_on_indirect: true,
                        ..RunOptions::default()
                    },
                    None,
                    Cancellation::NEVER,
                )
                .unwrap()
        };
        let mut known = machine();
        known.set_register(Gpr::Rax, 0x1234);
        let jump = run(known, &[0xff, 0xe0]); // jmp rax
        assert_eq!(
            jump.stop,
            StopKind::Indirect {
                target: Some(0x1234)
            }
        );
        assert_eq!((jump.stop_va, jump.steps), (ENTRY, 0));
        let unknown = run(Machine::strict(), &[0xff, 0xe0]);
        assert_eq!(unknown.stop, StopKind::Indirect { target: None });

        let input = || {
            let mut input = machine();
            input.set_register(Gpr::Rax, 0x1234);
            input
        };
        let call = run(input(), &[0xff, 0xd0, 0xc3]); // call rax; ret
        assert_eq!(
            call.stop,
            StopKind::Indirect {
                target: Some(0x1234)
            }
        );
        assert_eq!(call.steps, 0);
        assert_eq!(call.machine.register(Gpr::Rsp), RSP);
        let ret = run(input(), &[0x50, 0xc3]); // push rax; ret
        assert_eq!(
            ret.stop,
            StopKind::Indirect {
                target: Some(0x1234)
            }
        );
        assert_eq!((ret.stop_va, ret.steps), (ENTRY + 1, 1));
        assert_eq!(ret.machine.register(Gpr::Rsp), RSP - 8);
    }

    #[test]
    fn modeled_indirect_call_must_match_its_proven_target() {
        let slot = ENTRY + 0x100;
        let expected = ENTRY + 0x200;
        let mut bytes = vec![0x48, 0x83, 0xec, 0x28, 0xff, 0x15]; // sub rsp, 40; call [rip + slot]
        bytes.extend_from_slice(&i32::try_from(slot - (ENTRY + 10)).unwrap().to_le_bytes());
        bytes.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp, 40; ret
        let mut code = function(&bytes);
        let source = code.instructions[1].source;
        code.indirect_targets.push(crate::indirect::IndirectTarget {
            source_va: source.va,
            target_va: expected,
            kind: crate::indirect::Kind::Call,
            definitions: Vec::new(),
            pointer_slots: vec![crate::indirect::PointerSlot {
                va: slot,
                rva: (slot - 0x1400_00000) as u32,
                file_offset: 0,
                bytes: expected.to_le_bytes(),
                reads: vec![source],
            }],
        });
        let run = |address: u64| {
            let mut input = Machine::strict();
            input.map_stack(0x2000, 0x80, RSP, SAVED_RETURN).unwrap();
            input
                .map_memory(slot, address.to_le_bytes().to_vec(), false)
                .unwrap();
            input.run_with_hooks(
                &code,
                4,
                RunOptions {
                    external_calls: Some(ExternalCalls {
                        seed: 123,
                        stack_arguments: 0,
                    }),
                    ..RunOptions::default()
                },
                None,
                Cancellation::NEVER,
            )
        };
        assert_eq!(run(expected).unwrap().calls[0].target, expected);
        assert!(
            matches!(run(expected + 1), Err(EvalError::UnverifiedIndirectTarget {
            source_va, target_va, expected: proved,
        }) if source_va == source.va && target_va == expected + 1 && proved == expected)
        );
    }

    #[test]
    fn modeled_import_tail_call_reuses_the_return_slot_and_stack_arguments() {
        let slot = ENTRY + 0x100;
        let target = ENTRY + 0x200;
        let mut bytes = vec![0xff, 0x25]; // jmp qword ptr [rip + slot]
        bytes.extend_from_slice(&i32::try_from(slot - (ENTRY + 6)).unwrap().to_le_bytes());
        let code = function(&bytes);
        let run = |expected| {
            let mut input = Machine::strict();
            input.map_stack(0x2000, 0x80, RSP, SAVED_RETURN).unwrap();
            input
                .map_memory(slot, target.to_le_bytes().to_vec(), false)
                .unwrap();
            input.write_memory(RSP + 32, Width::W64, 0x32).unwrap();
            input.write_memory(RSP + 40, Width::W64, 0x40).unwrap();
            input.run_with_hooks(
                &code,
                1,
                RunOptions {
                    external_calls: Some(ExternalCalls {
                        seed: 123,
                        stack_arguments: 1,
                    }),
                    external_tail_calls: Some(&BTreeMap::from([(ENTRY, expected)])),
                    ..RunOptions::default()
                },
                None,
                Cancellation::NEVER,
            )
        };
        let result = run(target).unwrap();
        assert_eq!(result.stop, StopKind::Returned);
        assert_eq!(result.return_address, Some(SAVED_RETURN));
        assert_eq!(result.machine.register(Gpr::Rsp), RSP + 8);
        assert_eq!(result.calls[0].target, target);
        assert_eq!(result.calls[0].stack_arguments, [Some(0x40)]);
        assert!(matches!(
            run(target + 1),
            Err(EvalError::UnverifiedIndirectTarget {
                source_va: ENTRY,
                ..
            })
        ));
    }

    #[test]
    fn external_call_events_capture_arguments_and_preserve_nonvolatile_state() {
        fn ordered_calls(targets: [u64; 2]) -> Function {
            let mut bytes = Vec::new();
            for target in targets {
                let end = ENTRY + bytes.len() as u64 + 5;
                let displacement = i32::try_from(target - end).unwrap();
                bytes.push(0xe8);
                bytes.extend_from_slice(&displacement.to_le_bytes());
            }
            bytes.push(0xc3);
            function(&bytes)
        }

        let targets = [ENTRY + 0x100, ENTRY + 0x200];
        let run = |targets| {
            let mut input = Machine::strict();
            input.map_stack(0x2000, 0x80, RSP, SAVED_RETURN).unwrap();
            for (register, value) in frame::ARG_REGS.into_iter().zip([11, 22, 33, 44]) {
                input.set_register(register, value);
            }
            input.set_xmm(Xmm::Xmm0, 0x4009_21fb_5444_2d18);
            input.write_scalar(Xmm::Xmm1, u128::from(u32::MAX), 0x3fc0_0000);
            input.write_zmm(Xmm::Xmm2, [u128::MAX; 4], [0; 4]);
            input.set_ymm(Xmm::Xmm3, [u128::MAX - 7, 42]);
            input.set_register(Gpr::Rbx, 0x1234);
            input.set_zmm(Xmm::Xmm6, [1, 2, 3, 4]);
            input.write_memory(RSP + 32, Width::W64, 0x5678).unwrap();
            input.flags.zero = Some(true);
            input
                .run_with_hooks(
                    &ordered_calls(targets),
                    3,
                    RunOptions {
                        external_calls: Some(ExternalCalls {
                            seed: 123,
                            stack_arguments: 2,
                        }),
                        ..RunOptions::default()
                    },
                    None,
                    Cancellation::NEVER,
                )
                .unwrap()
        };
        let outcome = run(targets);
        assert_eq!(outcome.stop, StopKind::Returned);
        assert_eq!(
            outcome
                .calls
                .iter()
                .map(|event| event.target)
                .collect::<Vec<_>>(),
            targets
        );
        let first = &outcome.calls[0];
        assert_eq!(first.source.va, ENTRY);
        assert_eq!(first.arguments, [Some(11), Some(22), Some(33), Some(44)]);
        assert_eq!(
            first.xmm_arguments.map(|value| (value.bits, value.known)),
            [
                (0x4009_21fb_5444_2d18, u128::MAX),
                (0x3fc0_0000, u128::from(u32::MAX)),
                (0, 0),
                (u128::MAX - 7, u128::MAX),
            ],
        );
        assert!(
            outcome.calls[1]
                .xmm_arguments
                .iter()
                .all(|arg| arg.known == u128::MAX)
        );
        assert_ne!(outcome.calls[1].xmm_arguments, first.xmm_arguments);
        assert_eq!(first.stack_arguments, [Some(0x5678), None]);
        assert_eq!(outcome.calls[1].stack_arguments, first.stack_arguments);
        assert_eq!(outcome.machine.register(Gpr::Rbx), 0x1234);
        assert_eq!(outcome.machine.xmm(Xmm::Xmm6), 1);
        assert_ne!(outcome.machine.zmm(Xmm::Xmm6), [1, 2, 3, 4]);
        assert_eq!(outcome.machine.flags.zero, None);
        assert_eq!(outcome.machine.register(Gpr::Rsp), RSP + 8);
        assert_eq!(outcome.calls, run(targets).calls);
        let swapped = run([targets[1], targets[0]]);
        assert_ne!(outcome.calls, swapped.calls);
        assert_eq!(
            outcome.machine.register(Gpr::Rax),
            swapped.machine.register(Gpr::Rax)
        );
    }

    #[test]
    fn external_call_mode_rejects_internal_targets_and_oversized_arguments() {
        let ir = function(&[0xe8, 0, 0, 0, 0, 0x58, 0xc3]); // call next; pop rax; ret
        let run = |stack_arguments| {
            machine().run_with_hooks(
                &ir,
                5,
                RunOptions {
                    external_calls: Some(ExternalCalls {
                        seed: 1,
                        stack_arguments,
                    }),
                    ..RunOptions::default()
                },
                None,
                Cancellation::NEVER,
            )
        };
        assert!(matches!(run(0), Err(EvalError::Unsupported(ENTRY))));
        assert!(matches!(
            run(MAX_CALL_STACK_ARGUMENTS + 1),
            Err(EvalError::CallArgumentsBudget)
        ));
    }

    #[test]
    fn evex_scalar_fma_uses_only_mask_bit_zero_and_preserves_upper_xmm() {
        // vfmadd132ss xmm19{k3}{z}, xmm21, dword ptr [rdx]
        let ir = function(&[0x62, 0xe2, 0x55, 0x83, 0x99, 0x1a, 0xc3]);
        assert!(matches!(
            ir.instructions[0].operation,
            Operation::EvexFusedMultiplyAdd {
                destination: Xmm::Xmm19,
                second: Xmm::Xmm21,
                lanes: 1,
                ..
            }
        ));
        let upper = u128::MAX << 32;
        let initial = || {
            let mut input = Machine::strict();
            input.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
            input.set_zmm(Xmm::Xmm19, [upper | u128::from(2.0_f32.to_bits()), 1, 2, 3]);
            input
        };
        let mut input = initial();
        input.set_mask(MaskRegister::K3, 2);
        let output = input.run(&ir, 4).unwrap().machine;
        assert_eq!(output.zmm(Xmm::Xmm19), [upper, 0, 0, 0]);
        assert_eq!(output.mxcsr(), scalar::RESET_MXCSR);

        let mut input = initial();
        input.set_xmm(Xmm::Xmm21, u128::from(3.0_f32.to_bits()));
        input.set_register(Gpr::Rdx, 0x6000);
        input
            .map_memory(0x6000, 4.0_f32.to_le_bytes().to_vec(), false)
            .unwrap();
        input.set_mask(MaskRegister::K3, 3);
        let output = input.run(&ir, 4).unwrap().machine;
        assert_eq!(
            output.zmm(Xmm::Xmm19),
            [upper | u128::from(11.0_f32.to_bits()), 0, 0, 0]
        );
    }

    #[test]
    fn evex_fma_skips_inactive_memory_lanes_and_preserves_lane_parity() {
        // vfmsubadd132pd ymm19{k3}{z}, ymm21, ymmword ptr [rdx]
        let ir = function(&[0x62, 0xe2, 0xd5, 0xa3, 0x97, 0x1a, 0xc3]);
        let splat = |value: f64| u128::from(value.to_bits()) * ((1u128 << 64) + 1);
        let initial = |mask| {
            let mut input = Machine::strict();
            input.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
            input.set_zmm(Xmm::Xmm19, [splat(2.0); 4]);
            input.set_xmm(Xmm::Xmm21, splat(3.0));
            input.set_register(Gpr::Rdx, 0x6000);
            input
                .map_memory(0x6008, 4.0_f64.to_le_bytes().to_vec(), false)
                .unwrap();
            input.set_mask(MaskRegister::K3, mask);
            input
        };
        let output = initial(2).run(&ir, 4).unwrap().machine;
        assert_eq!(
            output.zmm(Xmm::Xmm19),
            [u128::from(5.0_f64.to_bits()) << 64, 0, 0, 0]
        );
        assert!(matches!(
            initial(3).run(&ir, 4),
            Err(EvalError::Memory {
                access: "read",
                address: 0x6000,
                bytes: 8
            })
        ));
    }

    #[test]
    fn evex_fma_broadcast_merges_and_sae_ignores_mxcsr_rounding_and_traps() {
        // vfmadd231ps zmm19{k3}, zmm21, dword ptr [rdx+64]{1to16}
        let ir = function(&[0x62, 0xe2, 0x55, 0x53, 0xb8, 0x5a, 0x10, 0xc3]);
        let mut input = machine();
        let splat = |value: f32| u128::from(value.to_bits()) * (u128::MAX / u128::from(u32::MAX));
        input.set_zmm(Xmm::Xmm19, [splat(2.0); 4]);
        input.set_zmm(Xmm::Xmm21, [splat(3.0); 4]);
        input.set_register(Gpr::Rdx, 0x6000);
        input
            .map_memory(0x6040, 4.0_f32.to_le_bytes().to_vec(), false)
            .unwrap();
        input.set_mask(MaskRegister::K3, 0x8001);
        let output = input.run(&ir, 4).unwrap().machine;
        let expected = u128::from(14.0_f32.to_bits());
        let low = u128::from(u32::MAX);
        assert_eq!(
            output.zmm(Xmm::Xmm19),
            [
                (splat(2.0) & !low) | expected,
                splat(2.0),
                splat(2.0),
                (splat(2.0) & !(low << 96)) | (expected << 96),
            ]
        );

        // vfmadd213sd xmm19{k3}, xmm21, xmm30, {ru-sae}
        let ir = function(&[0x62, 0x82, 0xd5, 0x53, 0xa9, 0xde, 0xc3]);
        let upper = u128::from(0x1234_5678_789a_bcdeu64) << 64;
        let one = u128::from(1.0_f64.to_bits());
        let initial = || {
            let mut input = machine();
            input.set_zmm(Xmm::Xmm19, [upper | one, 1, 2, 3]);
            input.set_xmm(Xmm::Xmm21, one);
            input.set_xmm(Xmm::Xmm30, u128::from(2.0_f64.powi(-53).to_bits()));
            input.set_mxcsr(0x2f84); // Down, precision unmasked, divide-by-zero sticky.
            input.set_mask(MaskRegister::K3, 1);
            input
        };
        let output = initial().run(&ir, 4).unwrap().machine;
        assert_eq!(output.zmm(Xmm::Xmm19), [upper | (one + 1), 0, 0, 0]);
        assert_eq!(output.mxcsr(), 0x2f84);

        // Remove ER and verify the same inexact input traps under MXCSR.
        let ir = function(&[0x62, 0x82, 0xd5, 0x03, 0xa9, 0xde, 0xc3]);
        assert!(matches!(
            initial().run(&ir, 4),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 0x20
            })
        ));
    }

    #[test]
    fn xmm_bit_moves_preserve_payload_and_follow_encoding_upper_rules() {
        let bits = 0xff80_0123_4567_89ab;
        for (operation, upper) in [
            (&[0x66, 0x48, 0x0f, 0x6e, 0xca][..], u128::MAX), // movq xmm1, rdx
            (&[0xc4, 0xe1, 0xf9, 0x6e, 0xca][..], 0),         // vmovq xmm1, rdx
        ] {
            let mut code = operation.to_vec();
            code.extend_from_slice(&[
                0x66, 0x0f, 0x7e, 0xc8, // movd eax, xmm1
                0x66, 0x48, 0x0f, 0x7e, 0x4c, 0x24, 0x08, // movq [rsp+8], xmm1
                0xc3,
            ]);
            let mut input = machine();
            input.set_register(Gpr::Rdx, bits);
            input.set_zmm(Xmm::Xmm1, [u128::MAX; 4]);
            let result = input.run(&function(&code), 8).unwrap().machine;
            assert_eq!(
                result.zmm(Xmm::Xmm1),
                [u128::from(bits), upper, upper, upper]
            );
            assert_eq!(result.register(Gpr::Rax), bits & u64::from(u32::MAX));
            assert_eq!(result.read_memory(RSP + 8, Width::W64).unwrap(), bits);
        }
    }

    #[test]
    fn vex_scalar_width_conversions_take_upper_bits_from_merge_register() {
        let upper = u128::from(0xa5a5_0123_7654_ffffu64) << 64;
        for (prefix, input, output) in [
            (
                0xf2,
                u128::from(2.5_f32.to_bits()),
                u128::from(2.5_f64.to_bits()),
            ),
            (
                0xf3,
                u128::from(2.5_f64.to_bits()),
                u128::from(2.5_f64.to_bits() & !u64::from(u32::MAX))
                    | u128::from(2.5_f32.to_bits()),
            ),
        ] {
            let code = function(&[0xc5, prefix, 0x5a, 0xd1, 0xc3]);
            let mut model = machine();
            model.set_zmm(Xmm::Xmm2, [u128::MAX; 4]);
            model.set_xmm(Xmm::Xmm1, upper | input);
            let result = model.run(&code, 4).unwrap().machine;
            assert_eq!(result.zmm(Xmm::Xmm2), [upper | output, 0, 0, 0]);
        }
    }

    #[test]
    fn evex_bit_moves_support_high_vector_registers_and_scaled_memory() {
        let code = function(&[
            0x62, 0x61, 0x7d, 0x08, 0x6e, 0xf8, // vmovd xmm31, eax
            0x62, 0x61, 0x7d, 0x08, 0x7e, 0xfa, // vmovd edx, xmm31
            0x62, 0x01, 0xfe, 0x08, 0x7e, 0xfe, // vmovq xmm31, xmm30
            0x62, 0x61, 0xfd, 0x08, 0x7e, 0x7c, 0x24, 0x01, // vmovq [rsp+8], xmm31
            0xc3,
        ]);
        let mut input = machine();
        let low_bits = 0x7ff0_0000_0000_0001;
        input.set_register(Gpr::Rax, 0xffff_00ff_ffe0_0001);
        input.set_register(Gpr::Rdx, u64::MAX);
        input.set_zmm(
            Xmm::Xmm30,
            [u128::from(low_bits) | (!u128::from(u64::MAX)), 1, 2, 3],
        );
        input.set_zmm(Xmm::Xmm31, [u128::MAX; 4]);
        let result = input.run(&code, 8).unwrap().machine;
        assert_eq!(result.register(Gpr::Rdx), 0xffe0_0001);
        assert_eq!(result.zmm(Xmm::Xmm31), [u128::from(low_bits), 0, 0, 0]);
        assert_eq!(result.read_memory(RSP + 8, Width::W64).unwrap(), low_bits);
    }

    #[test]
    fn signed_and_unsigned_comparisons_take_distinct_edges() {
        for (jcc, signed_comparison) in [(0x7c, true), (0x72, false)] {
            let code = [
                0x39, 0xd1, // cmp ecx, edx
                jcc, 6, 0xb8, 0, 0, 0, 0, 0xc3, // return 0
                0xb8, 1, 0, 0, 0, 0xc3, // return 1
            ];
            for (left, right) in [(i32::MIN, 1), (-1, 0), (2, -1), (0, 0), (3, 7)] {
                let expected = if signed_comparison {
                    left < right
                } else {
                    (left as u32) < (right as u32)
                };
                let mut initial = machine();
                initial.set_register(Gpr::Rcx, u64::from(left as u32));
                initial.set_register(Gpr::Rdx, u64::from(right as u32));
                let run = initial.run(&function(&code), 8).unwrap();
                assert_eq!(run.machine.register(Gpr::Rax), u64::from(expected));
                assert_eq!(
                    run.branches,
                    [BranchOutcome {
                        source_va: ENTRY + 2,
                        taken: expected,
                        next_va: ENTRY + if expected { 10 } else { 4 },
                    }]
                );
            }
        }
    }

    #[test]
    fn subregister_writes_and_undefined_arithmetic_flags_are_preserved() {
        let mut initial = machine();
        initial.set_register(Gpr::Rax, 0xfedc_ba98_7654_3210);
        let narrow = function(&[0xb4, 0xab, 0xb0, 0xcd, 0xc3]); // mov ah,ab; mov al,cd
        let result = initial.run(&narrow, 8).unwrap();
        assert_eq!(result.machine.register(Gpr::Rax), 0xfedc_ba98_7654_abcd);

        let mut initial = machine();
        initial.set_register(Gpr::Rax, 0xfedc_ba98_8000_0000);
        let mul = initial
            .run(&function(&[0x6b, 0xc0, 0xff, 0xc3]), 4)
            .unwrap(); // imul eax,eax,-1
        assert_eq!(mul.machine.register(Gpr::Rax), 0x8000_0000);
        assert_eq!(
            mul.machine.flags,
            Flags {
                carry: Some(true),
                overflow: Some(true),
                ..Flags::default()
            }
        );

        let mut initial = machine();
        initial.set_register(Gpr::Rax, 0xfedc_ba98_8000_0001);
        let sar = initial.run(&function(&[0xd1, 0xf8, 0xc3]), 4).unwrap(); // sar eax,1
        assert_eq!(sar.machine.register(Gpr::Rax), 0xc000_0000);
        assert_eq!(sar.machine.flags.carry, Some(true));
        assert_eq!(sar.machine.flags.overflow, Some(false));
        assert_eq!(sar.machine.flags.auxiliary, None);

        let mut initial = machine();
        initial.set_register(Gpr::Rax, 1 << 31);
        initial.flags.zero = Some(true);
        let btc = initial
            .run(&function(&[0x0f, 0xba, 0xf8, 0x1f, 0xc3]), 4)
            .unwrap(); // btc eax,31
        assert_eq!(btc.machine.register(Gpr::Rax), 0);
        assert_eq!(
            btc.machine.flags,
            Flags {
                carry: Some(true),
                zero: Some(true),
                ..Flags::default()
            }
        );
    }

    #[test]
    fn division_uses_the_full_dividend_and_traps_before_writing_outputs() {
        let run = |code: &[u8]| machine().run(&function(code), 32);
        let byte = run(&[0xb0, 0xf9, 0x66, 0x98, 0xb1, 3, 0xf6, 0xf9, 0xc3]).unwrap();
        assert_eq!(byte.machine.register(Gpr::Rax), 0xfffe);
        let word = run(&[
            0x66, 0xb8, 0xf9, 0xff, 0x66, 0x99, 0x66, 0xb9, 3, 0, 0x66, 0xf7, 0xf9, 0xc3,
        ])
        .unwrap();
        assert_eq!(
            (
                word.machine.register(Gpr::Rax),
                word.machine.register(Gpr::Rdx)
            ),
            (0xfffe, 0xffff)
        );
        let cross_half = run(&[
            0x31, 0xc0, 0xba, 1, 0, 0, 0, 0xb9, 3, 0, 0, 0, 0xf7, 0xf9, 0xc3,
        ])
        .unwrap();
        assert_eq!(
            (
                cross_half.machine.register(Gpr::Rax),
                cross_half.machine.register(Gpr::Rdx)
            ),
            (0x5555_5555, 1)
        );
        assert_eq!(cross_half.machine.flags, Flags::default());
        assert!(matches!(
            run(&[0x31, 0xc9, 0x99, 0xf7, 0xf9]),
            Err(EvalError::DivideByZero(_))
        ));
        assert!(matches!(
            run(&[
                0xb8, 0, 0, 0, 0x80, 0x99, 0xb9, 0xff, 0xff, 0xff, 0xff, 0xf7, 0xf9
            ]),
            Err(EvalError::DivideOverflow(_))
        ));
        assert_eq!(
            signed_division(Width::W64, 0, 1 << 63, u64::MAX, ENTRY),
            Err(EvalError::DivideOverflow(ENTRY))
        );
    }

    #[test]
    fn wide_multiply_reads_overlapping_input_before_writing_both_bytes() {
        for (modrm, expected, overflow) in [(0xe4, 0x01fe, true), (0xec, 0xfffe, false)] {
            let mut model = machine();
            model.set_register(Gpr::Rax, 0xabba_02ff);
            // MUL or IMUL AH uses the old AH as a factor and writes AX.
            let result = model.run(&function(&[0xf6, modrm, 0xc3]), 8).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax), 0xabba_0000 | expected);
            assert_eq!(
                result.machine.flags,
                Flags {
                    carry: Some(overflow),
                    overflow: Some(overflow),
                    ..Flags::default()
                }
            );
        }
    }

    #[test]
    fn unsigned_division_preserves_upper_byte_aliases_and_models_faults() {
        let mut model = machine();
        model.set_register(Gpr::Rax, 0xabba_0123);
        // The divisor is AL, which also receives the quotient.
        let result = model.run(&function(&[0xf6, 0xf0, 0xc3]), 8).unwrap();
        assert_eq!(result.machine.register(Gpr::Rax), 0xabba_0b08);

        for (divisor, error) in [
            (0, EvalError::DivideByZero(ENTRY)),
            (3, EvalError::DivideOverflow(ENTRY)),
        ] {
            let mut model = machine();
            model.set_register(Gpr::Rax, 0x0302);
            model.set_register(Gpr::Rcx, divisor);
            assert!(matches!(
                model.run(&function(&[0xf6, 0xf1, 0xc3]), 8),
                Err(found) if found == error
            ));
        }

        let result = machine().run(
            &function(&[
                0x31, 0xc0, 0xba, 1, 0, 0, 0, 0xb9, 3, 0, 0, 0, 0xf7, 0xf1, 0x74, 0, 0xc3,
            ]),
            16,
        );
        assert!(matches!(result, Err(EvalError::UndefinedFlag("ZF"))));
    }

    #[test]
    fn scalar_memory_load_clears_xmm_and_clears_ymm_upper_only_for_vex() {
        for (prefix, upper) in [([0xf3, 0x0f], u128::MAX), ([0xc5, 0xfa], 0)] {
            let code = function(&[
                prefix[0], prefix[1], 0x10, 0x01, // movss or vmovss xmm0, [rcx]
                0xf3, 0x0f, 0x11, 0xc1, // movss xmm1, xmm0 (opcode 11 register form)
                0xc3,
            ]);
            let mut model = machine();
            model
                .map_memory(0x4000, 0x8000_0000u32.to_le_bytes().to_vec(), false)
                .unwrap();
            model.set_register(Gpr::Rcx, 0x4000);
            model.set_ymm(Xmm::Xmm0, [u128::MAX; 2]);
            model.set_ymm(Xmm::Xmm1, [u128::MAX; 2]);
            model.flags.carry = Some(true);
            let flags = model.flags;
            let result = model.run(&code, 4).unwrap();
            assert_eq!(result.machine.ymm(Xmm::Xmm0), [0x8000_0000, upper]);
            assert_eq!(
                result.machine.ymm(Xmm::Xmm1),
                [u128::MAX ^ 0x7fff_ffff, u128::MAX]
            );
            assert_eq!(result.machine.flags, flags);
        }
        for other in [
            function(&[0xa5, 0xc3]),
            function(&[0x62, 0xf1, 0x7e, 0x08, 0x10, 0x01, 0xc3]),
        ] {
            assert!(matches!(
                other.instructions[0].operation,
                Operation::Unknown { .. }
            ));
        }
    }

    #[test]
    fn strict_model_requires_initialized_scalar_input() {
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        let code = function(&[0xf3, 0x0f, 0x10, 0xc1, 0xc3]); // movss xmm0, xmm1
        assert!(matches!(
            model.run(&code, 4),
            Err(EvalError::UninitializedScalar(Xmm::Xmm1))
        ));
    }

    #[test]
    fn quiet_comparisons_publish_unordered_flags_without_touching_xmm() {
        let left = 0xfedc_ba98_7654_3210_0123_4567_7fc0_0123;
        let right = 0x1234_5678_90ab_cdef_8123_4567_3f80_0000;
        let model = || {
            let mut model = machine();
            model.set_xmm(Xmm::Xmm0, left);
            model.set_xmm(Xmm::Xmm1, right);
            model.set_mxcsr(0x1f00); // invalid unmasked
            model.set_register(Gpr::Rax, 0xabcd_1234);
            model.set_register(Gpr::Rcx, 0x4000);
            model.map_memory(0x4000, vec![0xa5, 0x5a], true).unwrap();
            model.flags.auxiliary = Some(true);
            model.flags.sign = Some(true);
            model.flags.overflow = Some(true);
            model
        };
        let code = function(&[
            0x0f, 0x2e, 0xc1, // ucomiss xmm0, xmm1
            0x0f, 0x9a, 0xc4, // setp ah
            0x0f, 0x92, 0x01, // setb byte ptr [rcx]
            0xc3,
        ]);
        let result = model().run(&code, 8).unwrap().machine;
        assert_eq!(
            result.flags,
            Flags {
                carry: Some(true),
                parity: Some(true),
                zero: Some(true),
                auxiliary: Some(false),
                sign: Some(false),
                overflow: Some(false),
            }
        );
        assert_eq!(
            (result.xmm(Xmm::Xmm0), result.xmm(Xmm::Xmm1)),
            (left, right)
        );
        assert_eq!(result.mxcsr(), 0x1f00);
        assert_eq!(result.register(Gpr::Rax), 0xabcd_0134);
        assert_eq!(result.read_memory(0x4000, Width::W16).unwrap(), 0x5a01);

        let signaling = function(&[0x0f, 0x2f, 0xc1, 0xc3]); // comiss xmm0, xmm1
        assert!(matches!(
            model().run(&signaling, 4),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 1
            })
        ));
    }

    #[test]
    fn scalar_comparison_replaces_the_prior_integer_flags_definition() {
        let code = function(&[
            0x31, 0xc0, // xor eax, eax
            0x0f, 0x2e, 0xc1, // ucomiss xmm0, xmm1
            0x75, 0x01, // jne second return
            0xc3, 0xc3,
        ]);
        let reduced = simplify::opaque_predicates(&code, Cancellation::NEVER).unwrap();
        assert!(reduced.report.skipped.is_none());
        assert!(reduced.report.changes.is_empty());
        let mut model = machine();
        model.set_xmm(Xmm::Xmm0, u128::from(1.0_f32.to_bits()));
        model.set_xmm(Xmm::Xmm1, u128::from(2.0_f32.to_bits()));
        let result = model.run(&code, 8).unwrap();
        assert_eq!(result.branches.len(), 1);
        assert!(result.branches[0].taken);
    }

    #[test]
    fn partial_accumulator_writes_keep_the_reaching_return_width() {
        let recover = |bytes: &[u8], imported_result: Option<Width>| {
            let cancel = Cancellation::NEVER;
            let ir = function(bytes);
            let layout = flow::Layout::new(&ir, cancel).unwrap();
            let ssa = flow::Ssa::build(&layout, cancel).unwrap();
            calls::observed_result(
                &layout,
                &ssa,
                |_| imported_result.map(calls::CallResultWidth::Imported),
                cancel,
            )
            .unwrap()
            .integer()
        };
        let prefix = [0x31, 0xc0]; // xor eax, eax
        let comparison = [
            0x0f, 0x2f, 0xc1, // comiss xmm0, xmm1
            0x0f, 0x97, 0xc0, // seta al
            0xc3,
        ];
        let known = [prefix.as_slice(), comparison.as_slice()].concat();
        let result = recover(&known, None).unwrap();
        assert_eq!(result.width, Width::W32);
        assert!(
            result
                .writes
                .iter()
                .map(|source| source.va)
                .eq([ENTRY, ENTRY + 5])
        );
        assert!(recover(&comparison, None).is_none());

        let full = [
            &[0x48, 0xb8, 0, 0, 0, 0, 0xab, 0, 0, 0][..], // mov rax, 0xab00000000
            &comparison,
        ]
        .concat();
        assert_eq!(recover(&full, None).unwrap().width, Width::W64);
        let mut join = [
            0x85, 0xc9, 0x74, 4, // test ecx, ecx; je alternate
            0x89, 0xc8, 0xeb, 3, // mov eax, ecx; jmp join
            0x48, 0x89, 0xd0, // alternate: mov rax, rdx
            0xb0, 1, 0xc3, // join: mov al, 1; ret
        ];
        let result = recover(&join, None).unwrap();
        assert_eq!(result.width, Width::W64);
        assert!(result.writes.iter().map(|source| source.va).eq([
            ENTRY + 4,
            ENTRY + 8,
            ENTRY + 11
        ]));
        join[8..11].fill(0x90);
        assert!(recover(&join, None).is_none());

        let call = [0xe8, 0x20, 0, 0, 0, 0xb4, 0xff, 0xc3]; // call; mov ah, 0xff; ret
        assert!(recover(&call, None).is_none());
        assert!(recover(&call, Some(Width::W16)).is_none());
        assert_eq!(recover(&call, Some(Width::W32)).unwrap().width, Width::W32);
    }

    #[test]
    fn scalar_control_rejects_reserved_bits_and_unmasked_exceptions() {
        let mut model = machine();
        model
            .map_memory(0x4000, 0x0001_1f80u32.to_le_bytes().to_vec(), false)
            .unwrap();
        model.set_register(Gpr::Rcx, 0x4000);
        let load = function(&[0x0f, 0xae, 0x11, 0xc3]); // ldmxcsr [rcx]
        assert!(matches!(
            model.run(&load, 4),
            Err(EvalError::InvalidMxcsr {
                va: ENTRY,
                value: 0x0001_1f80
            })
        ));

        let mut model = machine();
        model.set_xmm(Xmm::Xmm0, u128::from(1.0_f64.to_bits()));
        model.set_xmm(Xmm::Xmm1, 0);
        assert_eq!(model.mxcsr(), 0x1f80);
        model.set_mxcsr(0x1d80); // unmask divide by zero
        let divide = function(&[0xf2, 0x0f, 0x5e, 0xc1, 0xc3]); // divsd xmm0, xmm1
        assert!(matches!(
            model.run(&divide, 4),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 4
            })
        ));
    }

    #[test]
    fn scalar_conversions_write_their_exact_register_slices() {
        let mut model = machine();
        let high = 0xfedc_ba98_7654_3210_0123_4567_0000_0000u128;
        model.set_xmm(Xmm::Xmm0, high);
        model.set_register(Gpr::Rcx, 0xaaaa_5555_ffff_ffff);
        model.set_register(Gpr::Rax, u64::MAX);
        model.flags.carry = Some(true);
        let flags = model.flags;
        let code = function(&[
            0xf3, 0x0f, 0x2a, 0xc1, // cvtsi2ss xmm0, ecx
            0xf3, 0x0f, 0x2c, 0xc0, // cvttss2si eax, xmm0
            0xc3,
        ]);
        let result = model.run(&code, 6).unwrap().machine;
        assert_eq!(
            result.xmm(Xmm::Xmm0),
            high | u128::from((-1.0_f32).to_bits())
        );
        assert_eq!(result.register(Gpr::Rax), u64::from(u32::MAX));
        assert_eq!(result.mxcsr(), 0x1f80);
        assert_eq!(result.flags, flags);
    }

    #[test]
    fn invalid_scalar_to_integer_conversion_respects_the_mask() {
        let code = function(&[0xf2, 0x48, 0x0f, 0x2c, 0xc0, 0xc3]); // cvttsd2si rax, xmm0
        let input = || {
            let mut model = machine();
            model.set_xmm(Xmm::Xmm0, u128::from(f64::INFINITY.to_bits()));
            model
        };
        let result = input().run(&code, 4).unwrap().machine;
        assert_eq!(result.register(Gpr::Rax), 1u64 << 63);
        assert_eq!(result.mxcsr(), 0x1f81);
        let mut unmasked = input();
        unmasked.set_mxcsr(0x1f00);
        assert!(matches!(
            unmasked.run(&code, 4),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 1
            })
        ));
    }

    #[test]
    fn legacy_xmm_self_xor_initializes_the_entire_destination() {
        for bytes in [
            &[0x0f, 0x57, 0xc0, 0xc3][..],       // xorps xmm0, xmm0
            &[0x66, 0x0f, 0x57, 0xc0, 0xc3][..], // xorpd xmm0, xmm0
            &[0x66, 0x0f, 0xef, 0xc0, 0xc3][..], // pxor xmm0, xmm0
        ] {
            let mut model = Machine::strict();
            model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
            let result = model.run(&function(bytes), 4).unwrap().machine;
            assert_eq!(result.read_scalar(Xmm::Xmm0, u128::MAX).unwrap(), 0);
        }
    }

    #[test]
    fn scalar_sqrt_reads_only_its_source_and_initializes_the_low_lane() {
        let code = function(&[0xf2, 0x0f, 0x51, 0xc1, 0xc3]); // sqrtsd xmm0, xmm1
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        model.set_xmm(Xmm::Xmm1, u128::from(9.0_f64.to_bits()));
        model.flags.zero = Some(true);
        let flags = model.flags;
        let output = model.run(&code, 4).unwrap().machine;
        assert_eq!(
            output.read_scalar(Xmm::Xmm0, u128::from(u64::MAX)).unwrap(),
            u128::from(3.0_f64.to_bits())
        );
        assert!(matches!(
            output.read_scalar(Xmm::Xmm0, u128::MAX),
            Err(EvalError::UninitializedScalar(Xmm::Xmm0))
        ));
        assert_eq!(output.flags, flags);
        assert_eq!(output.mxcsr(), 0x1f80);
    }

    #[test]
    fn scalar_selection_keeps_the_second_nan_payload() {
        let code = function(&[0xf3, 0x0f, 0x5f, 0xc1, 0xc3]); // maxss xmm0, xmm1
        let input = || {
            let mut model = machine();
            model.set_xmm(Xmm::Xmm0, 0xfedc_ba98_7654_3210_0123_4567_3f80_0000);
            model.set_xmm(Xmm::Xmm1, 0x7f80_0123); // signaling NaN
            model
        };
        let masked = input().run(&code, 4).unwrap().machine;
        assert_eq!(
            masked.xmm(Xmm::Xmm0),
            0xfedc_ba98_7654_3210_0123_4567_7f80_0123
        );
        assert_eq!(masked.mxcsr(), 0x1f81);
        let mut unmasked = input();
        unmasked.set_mxcsr(0x1f00);
        assert!(matches!(
            unmasked.run(&code, 4),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 1
            })
        ));
    }

    #[test]
    fn packed_move_checks_all_bytes_across_adjacent_mappings_before_storing() {
        let mut model = machine();
        model.map_memory(0x4000, (0..7).collect(), false).unwrap();
        model.map_memory(0x4007, (7..16).collect(), false).unwrap();
        model.map_memory(0x5000, vec![0xa5; 8], true).unwrap();
        model.map_memory(0x5008, vec![0x5a; 8], false).unwrap();
        model.map_memory(0x6000, vec![0; 8], true).unwrap();
        model.map_memory(0x6008, vec![0; 8], true).unwrap();
        model.load_xmm(Xmm::Xmm0, 0x4000).unwrap();
        assert!(matches!(
            model.store_xmm(0x5000, Xmm::Xmm0),
            Err(EvalError::Memory {
                access: "write",
                address: 0x5000,
                bytes: 16
            })
        ));
        assert_eq!(
            model.read_memory(0x5000, Width::W64).unwrap(),
            0xa5a5_a5a5_a5a5_a5a5
        );
        assert_eq!(
            model.read_memory(0x5008, Width::W64).unwrap(),
            0x5a5a_5a5a_5a5a_5a5a
        );
        model.store_xmm(0x6000, Xmm::Xmm0).unwrap();
        assert_eq!(
            model.read_memory(0x6000, Width::W64).unwrap(),
            0x0706_0504_0302_0100
        );
        assert_eq!(
            model.read_memory(0x6008, Width::W64).unwrap(),
            0x0f0e_0d0c_0b0a_0908
        );
        assert!(matches!(
            model.load_xmm(Xmm::Xmm1, 0x4001),
            Err(EvalError::Memory {
                access: "read",
                address: 0x4001,
                bytes: 16
            })
        ));
    }

    #[test]
    fn packed_spill_preserves_partial_initialization_in_strict_mode() {
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        model.set_xmm(Xmm::Xmm1, 0x1122_3344);
        let code = function(&[
            0xf3, 0x0f, 0x10, 0xc1, // movss xmm0, xmm1
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0x0f, 0x11, 0x04, 0x24, // movups [rsp], xmm0
            0x0f, 0x10, 0x14, 0x24, // movups xmm2, [rsp]
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ]);
        let output = model.run(&code, 8).unwrap().machine;
        assert_eq!(
            output.read_scalar(Xmm::Xmm2, u128::from(u32::MAX)).unwrap(),
            0x1122_3344
        );
        assert_eq!(
            output.read_memory(0x2000, Width::W64),
            Err(EvalError::UninitializedMemory(0x2004))
        );
        assert_eq!(
            output.read_scalar(Xmm::Xmm2, u128::MAX),
            Err(EvalError::UninitializedScalar(Xmm::Xmm2))
        );
    }

    #[test]
    fn avx_scalar_merge_keeps_unknown_lanes_and_defines_the_upper_ymm_half() {
        let code = function(&[0xc5, 0xfa, 0x10, 0xd1, 0xc3]); // vmovss xmm2, xmm0, xmm1
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        model.set_ymm(Xmm::Xmm0, [u128::MAX, u128::MAX]);
        model.set_ymm(Xmm::Xmm2, [u128::MAX, u128::MAX]);
        model.flags.carry = Some(true);
        model.set_mxcsr(0x3f85);
        let output = model.run(&code, 4).unwrap().machine;
        let low = u128::from(u32::MAX);
        assert_eq!(
            output.read_scalar(Xmm::Xmm2, low),
            Err(EvalError::UninitializedScalar(Xmm::Xmm2))
        );
        assert_eq!(output.read_scalar(Xmm::Xmm2, !low), Ok(!low));
        assert_eq!(output.ymm(Xmm::Xmm2)[1], 0);
        assert_eq!(output.ymm_upper_initialized[Xmm::Xmm2 as usize], u128::MAX);
        assert_eq!(output.flags.carry, Some(true));
        assert_eq!(output.mxcsr(), 0x3f85);
        let nonportable = function(&[0xc5, 0xfe, 0x10, 0xd1, 0xc3]);
        assert!(matches!(
            nonportable.instructions[0].operation,
            Operation::Unknown { .. }
        ));
    }

    #[test]
    fn avx_sqrt_ignores_the_low_merge_lane_and_traps_before_writing() {
        let code = function(&[0xc5, 0xfa, 0x51, 0xd1, 0xc3]); // vsqrtss xmm2, xmm0, xmm1
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        model.write_scalar(Xmm::Xmm0, !u128::from(u32::MAX), u128::MAX);
        model.set_xmm(Xmm::Xmm1, u128::from(4.0_f32.to_bits()));
        assert_eq!(
            model.run(&code, 4).unwrap().machine.ymm(Xmm::Xmm2),
            [!u128::from(u32::MAX) | u128::from(2.0_f32.to_bits()), 0]
        );

        let mut model = machine();
        model.set_ymm(Xmm::Xmm2, [0x1234, 0x5678]);
        model.set_mxcsr(0x1f00);
        let result = scalar::square_root(
            ScalarWidth::W32,
            u64::from((-1.0_f32).to_bits()),
            model.mxcsr(),
        );
        assert_eq!(
            model.finish_scalar_result(
                ENTRY,
                Xmm::Xmm2,
                Some(Xmm::Xmm0),
                u128::from(u32::MAX),
                result
            ),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 1
            })
        );
        assert_eq!(model.ymm(Xmm::Xmm2), [0x1234, 0x5678]);
        assert_eq!(model.mxcsr(), 0x1f01);
        let nonportable = function(&[0xc5, 0xfe, 0x51, 0xd1, 0xc3]);
        assert!(matches!(
            nonportable.instructions[0].operation,
            Operation::Unknown { .. }
        ));
    }

    #[test]
    fn avx_xor_of_identical_sources_initializes_the_full_destination() {
        for (bytes, destination) in [
            ([0xc5, 0xf0, 0x57, 0xc1, 0xc3], Xmm::Xmm0), // vxorps xmm0, xmm1, xmm1
            ([0xc5, 0xe5, 0x57, 0xd3, 0xc3], Xmm::Xmm2), // vxorpd ymm2, ymm3, ymm3
            ([0xc5, 0xd5, 0xef, 0xe5, 0xc3], Xmm::Xmm4), // vpxor ymm4, ymm5, ymm5
        ] {
            let mut model = Machine::strict();
            model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
            model.set_ymm(destination, [u128::MAX; 2]);
            let result = model.run(&function(&bytes), 4).unwrap().machine;
            assert_eq!(result.ymm(destination), [0; 2]);
            assert_eq!(result.read_scalar(destination, u128::MAX), Ok(0));
            assert_eq!(
                result.ymm_upper_initialized[destination as usize],
                u128::MAX
            );
        }
        let unequal = function(&[0xc5, 0xf0, 0x57, 0xc2, 0xc3]);
        assert!(matches!(
            unequal.instructions[0].operation,
            Operation::Unknown { .. }
        ));
    }

    #[test]
    fn avx_store_checks_the_full_span_and_32_byte_alignment() {
        let mut model = machine();
        model.set_ymm(Xmm::Xmm0, [u128::MAX, 0x0123]);
        model.map_memory(0x6000, vec![0xa5; 19], true).unwrap();
        model.map_memory(0x6013, vec![0x5a; 13], false).unwrap();
        assert_eq!(
            model.store_ymm(0x6000, Xmm::Xmm0),
            Err(EvalError::Memory {
                access: "write",
                address: 0x6000,
                bytes: 32
            })
        );
        let (bytes, _) = model.read_packed::<32>(0x6000).unwrap();
        assert_eq!(&bytes[..19], &[0xa5; 19]);
        assert_eq!(&bytes[19..], &[0x5a; 13]);

        let code = function(&[0xc5, 0xfd, 0x7f, 0x01, 0xc3]); // vmovdqa [rcx], ymm0; ret
        model.set_register(Gpr::Rcx, 0x6010);
        assert!(matches!(
            model.run(&code, 4),
            Err(EvalError::MisalignedMemory {
                va: ENTRY,
                address: 0x6010,
                alignment: 32
            })
        ));
    }

    #[test]
    fn packed_avx_checks_the_requested_register_and_memory_width() {
        let initial = || {
            let mut model = Machine::strict();
            model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
            let one = u128::from(1.0_f64.to_bits());
            model.set_xmm(Xmm::Xmm0, one | (one << 64));
            model.set_xmm(Xmm::Xmm1, one | (one << 64));
            model.set_ymm(Xmm::Xmm2, [u128::MAX; 2]);
            model
        };
        let xmm = function(&[0xc5, 0xf9, 0x59, 0xd1, 0xc3]); // vmulpd xmm2, xmm0, xmm1
        let ymm = function(&[0xc5, 0xfd, 0x59, 0xd1, 0xc3]); // vmulpd ymm2, ymm0, ymm1
        let result = initial().run(&xmm, 4).unwrap().machine;
        assert_eq!(result.ymm(Xmm::Xmm2), [result.xmm(Xmm::Xmm0), 0]);
        assert!(matches!(
            initial().run(&ymm, 4),
            Err(EvalError::UninitializedVector {
                register: Xmm::Xmm0,
                width: VectorWidth::W256
            })
        ));

        let memory = function(&[0xc5, 0xfd, 0x59, 0x11, 0xc3]); // vmulpd ymm2, ymm0, [rcx]
        let mut model = initial();
        let lane = u128::from(1.0_f64.to_bits());
        model.set_ymm(Xmm::Xmm0, [lane | (lane << 64); 2]);
        let input = pack_ymm(model.ymm(Xmm::Xmm0));
        model.set_register(Gpr::Rcx, 0x6001);
        model
            .map_memory(0x6001, input[..13].to_vec(), false)
            .unwrap();
        model
            .map_memory(0x600e, input[13..].to_vec(), false)
            .unwrap();
        let result = model.run(&memory, 4).unwrap().machine;
        assert_eq!(result.ymm(Xmm::Xmm2), result.ymm(Xmm::Xmm0));
    }

    #[test]
    fn packed_avx_input_traps_omit_post_computation_status_from_other_lanes() {
        let input = |values: [u32; 4]| {
            let mut bytes = [0; YMM_BYTES];
            for (out, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(values) {
                *out = value.to_le_bytes();
            }
            bytes
        };
        let left = input([0, 0x3f80_0000, 0x7f7f_ffff, 1]);
        let right = input([0, 0, 0x3f00_0000, 0x3f80_0000]);
        let evaluate = |mxcsr| {
            scalar::packed(
                VectorWidth::W128,
                ScalarWidth::W32,
                Some((ScalarOperator::Divide, left)),
                right,
                mxcsr,
            )
            .1
        };
        assert_eq!(evaluate(0x1f80), 0x2f);
        assert_eq!(evaluate(0x1f00), 0x07);
        assert_eq!(evaluate(0x1d80), 0x07);
        assert_eq!(evaluate(0x1e80), 0x07);
    }

    #[test]
    fn fma_keeps_the_exact_product_through_cancellation() {
        let evaluate = |width, operands| {
            scalar::fused(
                width,
                FmaOperator::MultiplyAdd,
                FmaOrder::Order213,
                operands,
                0,
                0x1f80,
            )
        };
        let one32 = 1.0_f32.to_bits() as u64;
        let one64 = 1.0_f64.to_bits();
        assert_eq!(
            evaluate(
                ScalarWidth::W32,
                [one32 + 1, one32 - 2, u64::from((-1.0_f32).to_bits())]
            ),
            (u64::from((-2.0_f32.powi(-46)).to_bits()), 0)
        );
        assert_eq!(
            evaluate(
                ScalarWidth::W64,
                [one64 + 1, one64 - 2, (-1.0_f64).to_bits()]
            ),
            ((-2.0_f64.powi(-104)).to_bits(), 0)
        );
        assert_eq!(
            evaluate(
                ScalarWidth::W64,
                [f64::MAX.to_bits(), 2.0_f64.to_bits(), (-f64::MAX).to_bits()]
            ),
            (f64::MAX.to_bits(), 0)
        );
        let nonportable = function(&[0xc4, 0xe2, 0x75, 0xa9, 0xc2, 0xc3]);
        assert!(matches!(
            nonportable.instructions[0].operation,
            Operation::Unknown { .. }
        ));
    }

    #[test]
    fn float_mask_comparison_uses_the_encoding_predicate_bits() {
        for (code, expected) in [
            (
                &[0xf3, 0x0f, 0xc2, 0xc1, 0xfa, 0xc3][..],
                FloatPredicate::LeOs,
            ),
            (&[0xc5, 0xf2, 0xc2, 0xc2, 0xf6, 0xc3], FloatPredicate::NleUq),
        ] {
            assert!(matches!(
                function(code).instructions[0].operation,
                Operation::FloatMaskCompare { predicate, .. } if predicate == expected
            ));
        }
        for code in [
            &[0xc5, 0xf6, 0xc2, 0xc2, 0, 0xc3][..], // Scalar VEX.L=1.
            &[0x62, 0xf1, 0x76, 0x08, 0xc2, 0xca, 0, 0xc3], // EVEX predicate mask.
        ] {
            assert!(matches!(
                function(code).instructions[0].operation,
                Operation::Unknown { .. }
            ));
        }
    }

    #[test]
    fn packed_widening_reads_only_the_low_64_bits_of_its_xmm_source() {
        let low = u64::from(1.25_f32.to_bits()) | (u64::from((-2.0_f32).to_bits()) << 32);
        let upper = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        model.set_xmm(Xmm::Xmm2, u128::from(low));
        model.set_ymm(Xmm::Xmm0, [u128::MAX, upper]);
        let code = function(&[
            0xf2, 0x0f, 0x10, 0xca, // movsd xmm1, xmm2; leaves the rest of xmm1 unknown
            0x0f, 0x5a, 0xc1, // cvtps2pd xmm0, xmm1
            0x66, 0x0f, 0x5a, 0xc0, // cvtpd2ps xmm0, xmm0; clears its high XMM half
            0xc3,
        ]);
        let result = model.run(&code, 8).unwrap().machine;
        assert_eq!(result.ymm(Xmm::Xmm0), [u128::from(low), upper]);
    }

    #[test]
    fn f16c_checks_the_whole_store_before_delivering_a_float_exception() {
        let code = function(&[0xc4, 0xe3, 0x79, 0x1d, 0x11, 0xfc, 0xc3]);
        assert!(matches!(
            code.instructions[0].operation,
            Operation::NarrowF16 {
                rounding: F16Rounding::Mxcsr,
                ..
            }
        ));
        let model = |writable| {
            let mut model = machine();
            model.set_register(Gpr::Rcx, 0x6001);
            model.set_xmm(Xmm::Xmm2, 0x7f80_0001); // signaling NaN
            model.set_mxcsr(0x1f00);
            model
                .map_memory(0x6001, vec![0xa5; writable], true)
                .unwrap();
            model
        };
        assert!(matches!(
            model(4).run(&code, 8),
            Err(EvalError::Memory {
                access: "write",
                address: 0x6001,
                bytes: 8,
            })
        ));
        assert!(matches!(
            model(8).run(&code, 8),
            Err(EvalError::SimdFloatingPoint {
                va: ENTRY,
                exceptions: 1,
            })
        ));
    }

    #[test]
    fn unsigned_conversions_check_the_rounded_integer_and_full_u64_range() {
        let convert = |value: f64, to, mxcsr| {
            scalar::scalar_to_unsigned(
                value.to_bits(),
                ScalarWidth::W64,
                to,
                FloatToUnsignedRounding::Mxcsr,
                mxcsr,
            )
        };
        assert_eq!(convert(-0.5, Width::W32, 0x1f80), (0, 0x20));
        assert_eq!(convert(-0.5, Width::W32, 0x3f80), (u64::from(u32::MAX), 1));
        assert_eq!(
            convert(4_294_967_295.5, Width::W32, 0x1f80),
            (u64::from(u32::MAX), 1)
        );
        let upper = 18_446_744_073_709_551_616.0_f64;
        let below = f64::from_bits(upper.to_bits() - 1);
        assert_eq!(convert(upper, Width::W64, 0x1f80), (u64::MAX, 1));
        assert_eq!(convert(below, Width::W64, 0x1f80), (u64::MAX - 2047, 0));
        assert_eq!(
            scalar::unsigned_to_scalar(
                u64::MAX,
                ScalarWidth::W64,
                Some(EmbeddedRounding::Down),
                0x1f80,
            ),
            (below.to_bits(), 0x20)
        );
    }

    #[test]
    fn avx_stack_spill_keeps_unknown_upper_bytes_until_zeroed() {
        let mut model = Machine::strict();
        model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
        model.set_xmm(Xmm::Xmm0, 0x1122_3344);
        model.set_register(Gpr::Rcx, 0x6000);
        model.map_memory(0x6000, vec![0xa5; 32], true).unwrap();
        let code = function(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0xc5, 0xfe, 0x7f, 0x04, 0x24, // vmovdqu [rsp], ymm0
            0xc5, 0xfe, 0x6f, 0x0c, 0x24, // vmovdqu ymm1, [rsp]
            0xc5, 0xf8, 0x77, // vzeroupper
            0xc5, 0xfe, 0x7f, 0x09, // vmovdqu [rcx], ymm1
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ]);
        let output = model.run(&code, 8).unwrap().machine;
        assert_eq!(
            output.read_memory(0x2010, Width::W64),
            Err(EvalError::UninitializedMemory(0x2010))
        );
        assert_eq!(output.ymm(Xmm::Xmm1), [0x1122_3344, 0]);
        assert_eq!(
            output.read_packed::<32>(0x6000).unwrap().0,
            pack_ymm([0x1122_3344, 0])
        );
    }

    #[test]
    fn strict_model_hides_the_synthetic_return_slot_from_sample_reads() {
        let initial = || {
            let mut model = Machine::strict();
            model.map_stack(0x2000, 64, 0x2028, SAVED_RETURN).unwrap();
            model
        };
        assert_eq!(
            initial().run(&function(&[0xc3]), 4).unwrap().return_address,
            SAVED_RETURN
        );
        let reads_caller = function(&[0x48, 0x8b, 0x04, 0x24, 0x48, 0x85, 0xc0, 0xc3]);
        assert!(matches!(
            initial().run_to_first_call(&reads_caller, 4, Cancellation::NEVER),
            Err(EvalError::UninitializedRegister(Register {
                parent: Gpr::Rax,
                ..
            }))
        ));
    }

    #[test]
    fn model_stops_at_limits_and_never_reads_external_memory_or_code() {
        assert!(matches!(
            machine().run(&function(&[0xeb, 0xfe]), 3),
            Err(EvalError::StepBudget(ENTRY))
        ));
        assert!(matches!(
            machine().run(&function(&[0xeb, 0x60]), 3),
            Err(EvalError::MissingInstruction(_))
        ));
        assert!(matches!(
            machine().run(&function(&[0x0f, 0xa2, 0xc3]), 3),
            Err(EvalError::Unsupported(ENTRY))
        ));
        assert!(matches!(
            machine().run(&function(&[0xe8, 0, 0, 0, 0, 0xc3]), 3),
            Err(EvalError::Unsupported(ENTRY))
        ));
        assert!(matches!(
            machine().run(&function(&[0x74, 0, 0xc3]), 3),
            Err(EvalError::UndefinedFlag("ZF"))
        ));
        assert!(matches!(
            machine().run(&function(&[0x48, 0x89, 0x04, 0x24, 0xc3]), 3),
            Err(EvalError::ReturnFrame(_))
        ));

        let mut initial = machine();
        initial.set_register(Gpr::Rcx, 0x10_0000);
        initial.map_memory(0x10_0000, vec![0; 4], false).unwrap();
        assert_eq!(
            initial.map_memory(0x10_0003, vec![0; 4], true),
            Err(EvalError::InvalidMapping)
        );
        assert!(matches!(
            initial.run(&function(&[0x89, 0x01, 0xc3]), 3),
            Err(EvalError::Memory {
                access: "write",
                ..
            })
        ));
    }
}
