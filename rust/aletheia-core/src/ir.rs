//! Versioned native IR. Each operation retains the location of its encoded
//! instruction. Effects are expressed before any dataflow or simplification.

pub mod calls;
pub mod deobf;
pub mod evaluate;
pub(crate) mod flow;
pub mod frame;
pub(crate) mod hardware_divide;
pub(crate) mod liveness;
pub(crate) mod selfcheck;
pub mod simplify;
pub mod strings;
pub mod types;
mod win64;
pub(crate) use win64::immediate_operand;

use serde::{Deserialize, Serialize};

pub(crate) use win64::{lift_decoded, lift_function};

/// Schema 2 adds `Shift.count: "cl"`, the rotate operators and the BitNot
/// `operator` field. Every schema-1 document is also a valid schema-2
/// document with the same meaning, so readers accept both.
pub const SCHEMA_VERSION: u32 = 2;
/// The oldest schema whose operations this crate reads with their original meaning.
pub const MIN_SCHEMA_VERSION: u32 = 1;

/// Whether functions of `version` can be evaluated and rewritten.
pub const fn supports_schema(version: u32) -> bool {
    MIN_SCHEMA_VERSION <= version && version <= SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub schema_version: u32,
    pub entry_va: u64,
    pub instructions: Vec<Instruction>,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_tables: Vec<crate::switches::JumpTable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indirect_targets: Vec<crate::indirect::IndirectTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcut_reads: Vec<ShortcutReads>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seh: Option<crate::pe::seh::Table>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cxx_eh: Option<crate::pe::cxx_eh::Table>,
    /// Proven non-local call outcomes keyed by call-site VA. Additive side
    /// table: schema-1 and schema-2 documents without it read as empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_effects: Vec<CallEffect>,
}

/// A proven effect of one call or transfer site, keyed by instruction VA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallEffect {
    pub va: u64,
    pub kind: CallEffectKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallEffectKind {
    /// The callee never returns to `return_va` (for example `exit`).
    NoReturn,
    /// The instruction itself ends control flow without returning
    /// (`__fastfail`, `int 0x29`, `ud2`-class terminators).
    Terminator,
    /// A tail transfer to `target`; the caller's frame is gone.
    TailCall { target: u64 },
    /// A tail jump through a this-adjusting thunk.
    Thunk { target: u64, this_adjust: u32 },
    /// A jump into another chunk of the same function.
    ChunkJump { chunk: u32 },
    /// A callee that pops `bytes` of stack arguments before returning.
    Purge { bytes: u32 },
}

/// File bytes that a simplified direct hop assumes instead of reading via the
/// original dispatcher. The evaluator still checks them at the hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutReads {
    pub jump_va: u64,
    pub reads: Vec<SnapshotRead>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRead {
    pub va: u64,
    pub width: Width,
    pub bits: u64,
}

impl SnapshotRead {
    pub(crate) fn from_bytes(va: u64, bytes: &[u8]) -> Option<Self> {
        let width = Width::from_bytes(bytes.len())?;
        let mut bits = [0; 8];
        bits[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            va,
            width,
            bits: u64::from_le_bytes(bits),
        })
    }
}

impl Function {
    pub(crate) fn jump_table(&self, dispatch_va: u64) -> Option<&crate::switches::JumpTable> {
        crate::switches::table_at(&self.jump_tables, dispatch_va)
    }

    pub(crate) fn indirect_target(
        &self,
        source_va: u64,
    ) -> Option<&crate::indirect::IndirectTarget> {
        crate::indirect::target_at(&self.indirect_targets, source_va)
    }

    pub(crate) fn call_effect(&self, va: u64) -> Option<&CallEffect> {
        self.call_effects
            .binary_search_by_key(&va, |effect| effect.va)
            .ok()
            .map(|index| &self.call_effects[index])
    }

    pub(crate) fn successors(&self, instruction: &Instruction) -> Successors<'_> {
        if let Some(effect) = self.call_effect(instruction.source.va)
            && matches!(
                effect.kind,
                CallEffectKind::NoReturn
                    | CallEffectKind::Terminator
                    | CallEffectKind::TailCall { .. }
            )
        {
            return Successors {
                ordinary: [None; 2],
                cases: &[],
                linear: false,
                unresolved: false,
            };
        }
        let (ordinary, linear, unresolved) = match instruction.operation {
            Operation::Jump {
                target: Target::Direct { va },
            } => ([Some(va), None], false, false),
            Operation::Branch {
                target_va,
                fallthrough_va,
                ..
            } => ([Some(target_va), Some(fallthrough_va)], false, false),
            Operation::Call { return_va, .. } => ([Some(return_va), None], true, false),
            Operation::Return { .. } => ([None, None], false, false),
            Operation::Jump { .. } => {
                if let Some(table) = self.jump_table(instruction.source.va) {
                    return Successors {
                        ordinary: [None; 2],
                        cases: &table.cases,
                        linear: false,
                        unresolved: false,
                    };
                }
                let target = self
                    .indirect_target(instruction.source.va)
                    .map(|proof| proof.target_va);
                ([target, None], false, target.is_none())
            }
            Operation::Unknown { .. } => ([None, None], false, true),
            _ => ([instruction.source.next_va(), None], true, false),
        };
        Successors {
            ordinary,
            cases: &[],
            linear,
            unresolved,
        }
    }
}

pub(crate) struct Successors<'a> {
    ordinary: [Option<u64>; 2],
    pub(crate) cases: &'a [crate::switches::Case],
    pub(crate) linear: bool,
    pub(crate) unresolved: bool,
}

impl Successors<'_> {
    pub(crate) fn addresses(&self) -> impl Iterator<Item = u64> + '_ {
        self.ordinary
            .into_iter()
            .flatten()
            .chain(self.cases.iter().map(|case| case.target_va))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    pub source: Source,
    pub operation: Operation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub va: u64,
    pub rva: Option<u32>,
    pub byte_len: u32,
}

impl Source {
    pub fn next_va(self) -> Option<u64> {
        self.va.checked_add(u64::from(self.byte_len))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Width {
    W8,
    W16,
    W32,
    W64,
}

impl Width {
    pub const fn bits(self) -> u32 {
        match self {
            Self::W8 => 8,
            Self::W16 => 16,
            Self::W32 => 32,
            Self::W64 => 64,
        }
    }

    pub const fn mask(self) -> u64 {
        u64::MAX >> (64 - self.bits())
    }

    fn from_bytes(bytes: usize) -> Option<Self> {
        match bytes {
            1 => Some(Self::W8),
            2 => Some(Self::W16),
            4 => Some(Self::W32),
            8 => Some(Self::W64),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gpr {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisterPart {
    Low8,
    High8,
    Low16,
    /// Writes clear the upper 32 bits of the parent register in Win64.
    Low32,
    Full64,
}

impl RegisterPart {
    pub const fn width(self) -> Width {
        match self {
            Self::Low8 | Self::High8 => Width::W8,
            Self::Low16 => Width::W16,
            Self::Low32 => Width::W32,
            Self::Full64 => Width::W64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    pub parent: Gpr,
    pub part: RegisterPart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressWidth {
    W32,
    W64,
}

/// The effective address is the wrapping sum of base, scaled index and
/// displacement in `width` bits. 32-bit addresses are then zero-extended.
/// An instruction-pointer-relative address is recorded as a resolved constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    pub width: AddressWidth,
    pub base: Option<Gpr>,
    pub index: Option<Gpr>,
    pub scale: u8,
    pub displacement: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Location {
    Register {
        register: Register,
    },
    /// A little-endian memory access of the specified width.
    Memory {
        address: Address,
        width: Width,
    },
}

impl Location {
    pub const fn width(self) -> Width {
        match self {
            Self::Register { register } => register.part.width(),
            Self::Memory { width, .. } => width,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Xmm {
    Xmm0,
    Xmm1,
    Xmm2,
    Xmm3,
    Xmm4,
    Xmm5,
    Xmm6,
    Xmm7,
    Xmm8,
    Xmm9,
    Xmm10,
    Xmm11,
    Xmm12,
    Xmm13,
    Xmm14,
    Xmm15,
    Xmm16,
    Xmm17,
    Xmm18,
    Xmm19,
    Xmm20,
    Xmm21,
    Xmm22,
    Xmm23,
    Xmm24,
    Xmm25,
    Xmm26,
    Xmm27,
    Xmm28,
    Xmm29,
    Xmm30,
    Xmm31,
}

impl Xmm {
    const LEGACY: [Self; 16] = [
        Self::Xmm0,
        Self::Xmm1,
        Self::Xmm2,
        Self::Xmm3,
        Self::Xmm4,
        Self::Xmm5,
        Self::Xmm6,
        Self::Xmm7,
        Self::Xmm8,
        Self::Xmm9,
        Self::Xmm10,
        Self::Xmm11,
        Self::Xmm12,
        Self::Xmm13,
        Self::Xmm14,
        Self::Xmm15,
    ];

    const ALL: [Self; 32] = [
        Self::Xmm0,
        Self::Xmm1,
        Self::Xmm2,
        Self::Xmm3,
        Self::Xmm4,
        Self::Xmm5,
        Self::Xmm6,
        Self::Xmm7,
        Self::Xmm8,
        Self::Xmm9,
        Self::Xmm10,
        Self::Xmm11,
        Self::Xmm12,
        Self::Xmm13,
        Self::Xmm14,
        Self::Xmm15,
        Self::Xmm16,
        Self::Xmm17,
        Self::Xmm18,
        Self::Xmm19,
        Self::Xmm20,
        Self::Xmm21,
        Self::Xmm22,
        Self::Xmm23,
        Self::Xmm24,
        Self::Xmm25,
        Self::Xmm26,
        Self::Xmm27,
        Self::Xmm28,
        Self::Xmm29,
        Self::Xmm30,
        Self::Xmm31,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskRegister {
    K0,
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
}

impl MaskRegister {
    const ALL: [Self; 8] = [
        Self::K0,
        Self::K1,
        Self::K2,
        Self::K3,
        Self::K4,
        Self::K5,
        Self::K6,
        Self::K7,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MaskLocation {
    Register { register: MaskRegister },
    Gpr { register: Register },
    Memory { address: Address },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorMask {
    pub register: MaskRegister,
    pub zeroing: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarWidth {
    W32,
    W64,
}

impl ScalarWidth {
    pub const fn width(self) -> Width {
        match self {
            Self::W32 => Width::W32,
            Self::W64 => Width::W64,
        }
    }

    pub(crate) const fn bytes(self) -> u8 {
        match self {
            Self::W32 => 4,
            Self::W64 => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VectorWidth {
    W128,
    W256,
}

impl VectorWidth {
    pub const fn bytes(self) -> u8 {
        match self {
            Self::W128 => 16,
            Self::W256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScalarLocation {
    Xmm { register: Xmm },
    Memory { address: Address },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackedLocation {
    /// Operand width selects the XMM, YMM, or ZMM view of this register.
    Register {
        register: Xmm,
    },
    Memory {
        address: Address,
    },
}

impl PackedLocation {
    pub(crate) fn scalar(self) -> ScalarLocation {
        match self {
            Self::Register { register } => ScalarLocation::Xmm { register },
            Self::Memory { address } => ScalarLocation::Memory { address },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackedDwordOperator {
    AddWrapping,
    MultiplyLow,
    SignedMinimum,
    SignedMaximum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackedConversion {
    DqToPs,
    DqToPd,
    PsToPd,
    PdToPs,
    PsToDq,
    TruncatePsToDq,
    PdToDq,
    TruncatePdToDq,
}

impl PackedConversion {
    pub(crate) const fn element_widths(self) -> (ScalarWidth, ScalarWidth) {
        use ScalarWidth::{W32, W64};
        match self {
            Self::DqToPs | Self::PsToDq | Self::TruncatePsToDq => (W32, W32),
            Self::DqToPd | Self::PsToPd => (W32, W64),
            Self::PdToPs | Self::PdToDq | Self::TruncatePdToDq => (W64, W32),
        }
    }

    pub(crate) fn byte_widths(self, lanes: u8, vex: bool) -> Option<(u8, u8)> {
        let (input, output) = self.element_widths();
        let input = input.bytes().checked_mul(lanes)?;
        let output = output.bytes().checked_mul(lanes)?;
        let encoded = input.max(output);
        (encoded == 16 || (vex && encoded == 32)).then_some((input, output))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatEstimate {
    Reciprocal,
    ReciprocalSquareRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum F16Rounding {
    NearestEven,
    Down,
    Up,
    TowardZero,
    Mxcsr,
}

/// EVEX embedded rounding, which also suppresses SIMD floating-point exceptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedRounding {
    NearestEven,
    Down,
    Up,
    TowardZero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FloatToIntegerRounding {
    Mxcsr,
    Embedded { rounding: EmbeddedRounding },
    Truncate { suppress_exceptions: bool },
}

pub use FloatToIntegerRounding as FloatToUnsignedRounding;

impl FloatToIntegerRounding {
    pub(crate) const fn suppresses_exceptions(self) -> bool {
        matches!(
            self,
            Self::Embedded { .. }
                | Self::Truncate {
                    suppress_exceptions: true
                }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackedUnsignedConversion {
    ToFloat {
        input: ScalarWidth,
        output: ScalarWidth,
        #[serde(skip_serializing_if = "Option::is_none")]
        rounding: Option<EmbeddedRounding>,
    },
    ToUnsigned {
        input: ScalarWidth,
        output: ScalarWidth,
        rounding: FloatToUnsignedRounding,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackedHalfConversion {
    ToHalf {
        integer_width: Width,
        signed: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        rounding: Option<EmbeddedRounding>,
    },
    ToInteger {
        integer_width: Width,
        signed: bool,
        rounding: FloatToIntegerRounding,
    },
}

impl PackedHalfConversion {
    pub(crate) const fn widths(self) -> (Width, Width) {
        match self {
            Self::ToHalf { integer_width, .. } => (integer_width, Width::W16),
            Self::ToInteger { integer_width, .. } => (Width::W16, integer_width),
        }
    }

    pub(crate) const fn suppresses_exceptions(self) -> bool {
        match self {
            Self::ToHalf { rounding, .. } => rounding.is_some(),
            Self::ToInteger { rounding, .. } => rounding.suppresses_exceptions(),
        }
    }
}

impl F16Rounding {
    pub(crate) const fn from_immediate(immediate: u8) -> Self {
        match immediate & 7 {
            0 => Self::NearestEven,
            1 => Self::Down,
            2 => Self::Up,
            3 => Self::TowardZero,
            _ => Self::Mxcsr,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FmaOrder {
    Order132,
    Order213,
    Order231,
}

impl FmaOrder {
    pub(crate) const fn operands(self) -> [usize; 3] {
        match self {
            Self::Order132 => [0, 2, 1],
            Self::Order213 => [1, 0, 2],
            Self::Order231 => [1, 2, 0],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FmaOperator {
    MultiplyAdd,
    MultiplySubtract,
    NegativeMultiplyAdd,
    NegativeMultiplySubtract,
    MultiplyAddSubtract,
    MultiplySubtractAdd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarOperator {
    Add,
    Subtract,
    Multiply,
    Divide,
    Minimum,
    Maximum,
}

/// The x86 immediate predicates for floating-point comparisons that produce masks.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatPredicate {
    EqOq,
    LtOs,
    LeOs,
    UnordQ,
    NeqUq,
    NltUs,
    NleUs,
    OrdQ,
    EqUq,
    NgeUs,
    NgtUs,
    FalseOq,
    NeqOq,
    GeOs,
    GtOs,
    TrueUq,
    EqOs,
    LtOq,
    LeOq,
    UnordS,
    NeqUs,
    NltUq,
    NleUq,
    OrdS,
    EqUs,
    NgeUq,
    NgtUq,
    FalseOs,
    NeqOs,
    GeOq,
    GtOq,
    TrueUs,
}

impl FloatPredicate {
    const ENCODINGS: [(Self, &str); 32] = {
        use FloatPredicate::*;
        [
            (EqOq, "eq_oq"),
            (LtOs, "lt_os"),
            (LeOs, "le_os"),
            (UnordQ, "unord_q"),
            (NeqUq, "neq_uq"),
            (NltUs, "nlt_us"),
            (NleUs, "nle_us"),
            (OrdQ, "ord_q"),
            (EqUq, "eq_uq"),
            (NgeUs, "nge_us"),
            (NgtUs, "ngt_us"),
            (FalseOq, "false_oq"),
            (NeqOq, "neq_oq"),
            (GeOs, "ge_os"),
            (GtOs, "gt_os"),
            (TrueUq, "true_uq"),
            (EqOs, "eq_os"),
            (LtOq, "lt_oq"),
            (LeOq, "le_oq"),
            (UnordS, "unord_s"),
            (NeqUs, "neq_us"),
            (NltUq, "nlt_uq"),
            (NleUq, "nle_uq"),
            (OrdS, "ord_s"),
            (EqUs, "eq_us"),
            (NgeUq, "nge_uq"),
            (NgtUq, "ngt_uq"),
            (FalseOs, "false_os"),
            (NeqOs, "neq_os"),
            (GeOq, "ge_oq"),
            (GtOq, "gt_oq"),
            (TrueUs, "true_us"),
        ]
    };

    pub(crate) const fn from_immediate(immediate: u8, vex: bool) -> Self {
        let predicate_bits = if vex { 0x1f } else { 0x07 };
        Self::ENCODINGS[(immediate & predicate_bits) as usize].0
    }

    pub const fn immediate(self) -> u8 {
        self as u8
    }

    pub(crate) const fn name(self) -> &'static str {
        Self::ENCODINGS[self as usize].1
    }
}

/// Signaling compares raise invalid for either NaN class; quiet compares do so only for sNaN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarCompareMode {
    Signaling,
    Quiet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Value {
    Read { location: Location },
    Immediate { width: Width, bits: u64 },
}

impl Value {
    pub const fn width(self) -> Width {
        match self {
            Self::Read { location } => location.width(),
            Self::Immediate { width, .. } => width,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Extend {
    None,
    Zero,
    Sign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Alu {
    Add,
    Subtract,
    And,
    Or,
    Xor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarryOp {
    Add,
    Subtract,
}

impl CarryOp {
    pub(crate) fn operands_cancel(self, destination: Location, source: Value) -> bool {
        self == Self::Subtract
            && matches!(destination, Location::Register { .. })
            && source
                == (Value::Read {
                    location: destination,
                })
    }
}

/// The in-place register rewrite of [`Operation::BitNot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitwiseUnary {
    /// Complement every bit.
    #[default]
    Not,
    /// Reverse the byte order of the whole register view.
    ByteSwap,
}

impl BitwiseUnary {
    pub const fn is_not(&self) -> bool {
        matches!(self, Self::Not)
    }

    /// The result of the rewrite on the low `width` bits of `value`. A byte
    /// swap of an 8- or 16-bit view is undefined and yields `None`.
    pub const fn apply(self, width: Width, value: u64) -> Option<u64> {
        match (self, width) {
            (Self::Not, _) => Some(!value & width.mask()),
            (Self::ByteSwap, Width::W32) => Some((value as u32).swap_bytes() as u64),
            (Self::ByteSwap, Width::W64) => Some(value.swap_bytes()),
            (Self::ByteSwap, Width::W8 | Width::W16) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shift {
    Left,
    RightLogical,
    RightArithmetic,
    RotateLeft,
    RotateRight,
}

impl Shift {
    pub(crate) const fn mnemonic(self) -> &'static str {
        match self {
            Self::Left => "shl",
            Self::RightLogical => "shr",
            Self::RightArithmetic => "sar",
            Self::RotateLeft => "rol",
            Self::RotateRight => "ror",
        }
    }

    /// Rotates write only CF and OF. Shifts write every arithmetic flag.
    pub const fn rotates(self) -> bool {
        matches!(self, Self::RotateLeft | Self::RotateRight)
    }

    pub(crate) fn valid_flagless(
        self,
        destination: Register,
        source: Location,
        count: Register,
    ) -> bool {
        !self.rotates()
            && matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64)
            && source.width() == destination.part.width()
            && count.part == RegisterPart::Low8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoubleShiftDirection {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarryRotateDirection {
    Left,
    Right,
}

impl CarryRotateDirection {
    pub(crate) const fn mnemonic(self) -> &'static str {
        match self {
            Self::Left => "rcl",
            Self::Right => "rcr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarryControl {
    Clear,
    Set,
    Complement,
}

impl DoubleShiftDirection {
    pub(crate) const fn mnemonic(self) -> &'static str {
        match self {
            Self::Left => "shld",
            Self::Right => "shrd",
        }
    }
}

/// The count operand of [`Operation::Shift`]. JSON keeps the schema-1 form
/// for an immediate (a bare integer) and writes a CL count as `"cl"`, which
/// a schema-1 reader rejects instead of misreading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftCount {
    /// The count after the hardware mask. A memory operand still requires
    /// write access for a masked count of zero. Rotates keep the masked
    /// count for OF before reducing by operand width.
    Immediate(u8),
    /// CL masked to five bits, or six for a 64-bit operand. The destination
    /// is written even for a masked count of zero, but the flags are then
    /// unchanged, so a CL count only may write flags.
    Cl,
}

impl ShiftCount {
    /// The register a CL count reads.
    pub const REGISTER: Register = Register {
        parent: Gpr::Rcx,
        part: RegisterPart::Low8,
    };

    /// The hardware count mask for an operand width.
    pub const fn mask(width: Width) -> u8 {
        if matches!(width, Width::W64) { 63 } else { 31 }
    }

    pub(crate) fn valid_rotate_right_immediate(
        destination: Register,
        source: Location,
        count: u8,
    ) -> bool {
        let width = destination.part.width();
        matches!(width, Width::W32 | Width::W64)
            && source.width() == width
            && count <= Self::mask(width)
    }

    pub(crate) fn carry_rotation_distance(width: Width, masked_count: u8) -> u8 {
        masked_count % (width.bits() as u8 + 1)
    }

    pub(crate) fn valid_double_shift(self, destination: Location, source: Register) -> bool {
        let width = destination.width();
        width != Width::W8
            && width == source.part.width()
            && self
                .immediate()
                .is_none_or(|count| count <= Self::mask(width))
    }

    pub(crate) const fn valid_immediate(count: u8, destination: Location, operator: Shift) -> bool {
        let width = destination.width();
        count <= Self::mask(width)
            && (matches!(destination, Location::Memory { .. })
                || count != 0 && (operator.rotates() || (count as u32) < width.bits()))
    }

    pub const fn immediate(self) -> Option<u8> {
        match self {
            Self::Immediate(count) => Some(count),
            Self::Cl => None,
        }
    }
}

impl Serialize for ShiftCount {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Immediate(count) => serializer.serialize_u8(count),
            Self::Cl => serializer.serialize_str("cl"),
        }
    }
}

impl<'de> Deserialize<'de> for ShiftCount {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Count;
        impl serde::de::Visitor<'_> for Count {
            type Value = ShiftCount;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a shift count from 0 to 255 or \"cl\"")
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<ShiftCount, E> {
                u8::try_from(value)
                    .map(ShiftCount::Immediate)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Unsigned(value), &self))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<ShiftCount, E> {
                if value == "cl" {
                    Ok(ShiftCount::Cl)
                } else {
                    Err(E::invalid_value(serde::de::Unexpected::Str(value), &self))
                }
            }
        }
        deserializer.deserialize_any(Count)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagEffects {
    /// Write CF, PF, AF, ZF, SF and OF for addition or subtraction.
    Arithmetic,
    /// Write arithmetic flags except CF, which retains its previous value.
    PreserveCarry,
    /// Clear CF and OF, update PF/ZF/SF, and leave AF undefined.
    Logical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    Overflow,
    NoOverflow,
    Below,
    AboveOrEqual,
    Equal,
    NotEqual,
    BelowOrEqual,
    Above,
    Sign,
    NoSign,
    Parity,
    NoParity,
    Less,
    GreaterOrEqual,
    LessOrEqual,
    Greater,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Direct {
        va: u64,
    },
    /// The operand is available, but the static destination is unresolved.
    Indirect {
        location: Location,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepeatByteOperator {
    Copy,
    Fill,
}

impl RepeatByteOperator {
    pub(crate) const COUNT: Register = Register {
        parent: Gpr::Rcx,
        part: RegisterPart::Full64,
    };
    pub(crate) const DESTINATION: Register = Register {
        parent: Gpr::Rdi,
        part: RegisterPart::Full64,
    };

    pub(crate) const fn source(self) -> Register {
        match self {
            Self::Copy => Register {
                parent: Gpr::Rsi,
                part: RegisterPart::Full64,
            },
            Self::Fill => Register {
                parent: Gpr::Rax,
                part: RegisterPart::Low8,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    /// CLD or STD. Only the direction flag changes.
    SetDirection {
        backwards: bool,
    },
    /// Repeat a byte copy or fill using the 64-bit string registers.
    RepeatByte {
        operator: RepeatByteOperator,
    },
    Nop,
    Move {
        destination: Location,
        source: Value,
        extend: Extend,
    },
    /// Legacy MOVSS/MOVSD. A register copy preserves the upper destination bits.
    /// A memory load clears them within XMM. Legacy and VEX stores share the
    /// same effect: writing only the scalar width to memory.
    ScalarMove {
        destination: ScalarLocation,
        source: ScalarLocation,
        width: ScalarWidth,
    },
    /// Integer bits copied into the low XMM lane. The rest of XMM is zero.
    BitsToXmm {
        destination: Xmm,
        source: Location,
        zero_above_xmm: bool,
    },
    XmmToBits {
        destination: Location,
        source: Xmm,
    },
    CopyLow64BitsXmm {
        destination: Xmm,
        source: Xmm,
        zero_above_xmm: bool,
    },
    /// A VEX register move takes the low lane and the remaining XMM lanes from
    /// separate operands and clears the upper YMM half.
    MergeAvxScalar {
        destination: Xmm,
        merge: Xmm,
        source: Xmm,
        width: ScalarWidth,
    },
    /// A VEX scalar memory load clears all destination bits above the scalar.
    LoadAvxScalar {
        destination: Xmm,
        address: Address,
        width: ScalarWidth,
    },
    /// Reads the destination and source low lanes, updating MXCSR and the destination low lane.
    ScalarArithmetic {
        destination: Xmm,
        source: ScalarLocation,
        width: ScalarWidth,
        operator: ScalarOperator,
    },
    /// Reads only the source low lane and preserves the destination's upper bits.
    ScalarSqrt {
        destination: Xmm,
        source: ScalarLocation,
        width: ScalarWidth,
    },
    /// Uses the first source for both the left operand and the remaining XMM
    /// bits. A successful write also clears the upper YMM half.
    AvxScalarArithmetic {
        destination: Xmm,
        left: Xmm,
        source: ScalarLocation,
        width: ScalarWidth,
        operator: ScalarOperator,
    },
    /// Takes the square root of the second source and fills the remaining XMM
    /// bits from the first source. A successful write clears the upper YMM half.
    AvxScalarSqrt {
        destination: Xmm,
        merge: Xmm,
        source: ScalarLocation,
        width: ScalarWidth,
    },
    AvxPackedArithmetic {
        destination: Xmm,
        left: Xmm,
        source: PackedLocation,
        width: VectorWidth,
        element_width: ScalarWidth,
        operator: ScalarOperator,
    },
    AvxPackedSqrt {
        destination: Xmm,
        source: PackedLocation,
        width: VectorWidth,
        element_width: ScalarWidth,
    },
    /// VEX FMA3. The destination is also the first encoded input. An absent
    /// vector width selects the scalar form that preserves the rest of XMM.
    FusedMultiplyAdd {
        destination: Xmm,
        second: Xmm,
        third: PackedLocation,
        order: FmaOrder,
        operator: FmaOperator,
        element_width: ScalarWidth,
        #[serde(skip_serializing_if = "Option::is_none")]
        vector_width: Option<VectorWidth>,
    },
    /// The destination is the first encoded input. One lane selects the
    /// scalar form and preserves the rest of XMM. Bits above VL are cleared.
    EvexFusedMultiplyAdd {
        destination: Xmm,
        second: Xmm,
        third: PackedLocation,
        order: FmaOrder,
        operator: FmaOperator,
        element_width: ScalarWidth,
        lanes: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        mask: Option<VectorMask>,
        broadcast: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        rounding: Option<EmbeddedRounding>,
    },
    /// Writes an all-zero or all-one mask per lane. An absent vector width
    /// selects the scalar form. VEX scalar forms take upper XMM bits from lhs.
    FloatMaskCompare {
        destination: Xmm,
        lhs: Xmm,
        rhs: PackedLocation,
        predicate: FloatPredicate,
        element_width: ScalarWidth,
        #[serde(skip_serializing_if = "Option::is_none")]
        vector_width: Option<VectorWidth>,
        vex: bool,
    },
    /// Reads and writes the same lane count at potentially different widths.
    /// The converted lanes occupy the low destination bits. SSE preserves
    /// the upper YMM half, while VEX writes clear any unused destination bits.
    PackedConvert {
        destination: Xmm,
        source: PackedLocation,
        conversion: PackedConversion,
        lanes: u8,
        vex: bool,
    },
    /// `width` describes the expanded binary32 vector.
    WidenF16 {
        destination: Xmm,
        source: PackedLocation,
        width: VectorWidth,
    },
    /// `width` describes the binary32 source. Memory receives half that byte width.
    NarrowF16 {
        destination: PackedLocation,
        source: Xmm,
        width: VectorWidth,
        rounding: F16Rounding,
    },
    /// SSE or VEX binary32 estimate. Only a VEX scalar form has a merge source.
    EstimateFloat {
        destination: Xmm,
        source: PackedLocation,
        operation: FloatEstimate,
        #[serde(skip_serializing_if = "Option::is_none")]
        vector_width: Option<VectorWidth>,
        #[serde(skip_serializing_if = "Option::is_none")]
        merge: Option<Xmm>,
        vex: bool,
    },
    /// Compares low scalar lanes and writes arithmetic flags and MXCSR status.
    ScalarCompare {
        left: Xmm,
        right: ScalarLocation,
        width: ScalarWidth,
        mode: ScalarCompareMode,
    },
    SignedToScalar {
        destination: Xmm,
        source: Location,
        width: ScalarWidth,
    },
    ScalarToSigned {
        destination: Register,
        source: ScalarLocation,
        width: ScalarWidth,
        truncate: bool,
    },
    UnsignedToScalar {
        destination: Xmm,
        merge: Xmm,
        source: Location,
        width: ScalarWidth,
        #[serde(skip_serializing_if = "Option::is_none")]
        rounding: Option<EmbeddedRounding>,
    },
    ScalarToUnsigned {
        destination: Register,
        source: ScalarLocation,
        width: ScalarWidth,
        rounding: FloatToUnsignedRounding,
    },
    IntegerToHalf {
        destination: Xmm,
        merge: Xmm,
        source: Location,
        signed: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        rounding: Option<EmbeddedRounding>,
    },
    HalfToInteger {
        destination: Register,
        source: ScalarLocation,
        signed: bool,
        rounding: FloatToIntegerRounding,
    },
    PackedHalfInteger {
        destination: Xmm,
        source: PackedLocation,
        conversion: PackedHalfConversion,
        lanes: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        mask: Option<VectorMask>,
        broadcast: bool,
    },
    EvexPackedUnsigned {
        destination: Xmm,
        source: PackedLocation,
        conversion: PackedUnsignedConversion,
        lanes: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        mask: Option<VectorMask>,
        broadcast: bool,
    },
    MoveMask {
        destination: MaskLocation,
        source: MaskLocation,
        width: Width,
    },
    ConvertScalar {
        destination: Xmm,
        source: ScalarLocation,
        from: ScalarWidth,
        to: ScalarWidth,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        merge: Option<Xmm>,
    },
    ZeroXmm {
        destination: Xmm,
    },
    CopyXmm {
        destination: Xmm,
        source: Xmm,
    },
    /// Legacy SSE operation on four 32-bit lanes. The destination supplies
    /// the left operand. Memory sources require 16-byte alignment.
    PackedDword {
        destination: Xmm,
        source: PackedLocation,
        operator: PackedDwordOperator,
    },
    /// Legacy PSRLDQ. Counts of 16 bytes or more clear the low 128 bits.
    ShiftXmmBytesRight {
        destination: Xmm,
        count: u8,
    },
    /// Reads all 16 bytes, with an alignment check for the aligned encodings.
    LoadXmm {
        destination: Xmm,
        address: Address,
        aligned: bool,
    },
    /// Writes all 16 bytes, with an alignment check for the aligned encodings.
    StoreXmm {
        source: Xmm,
        address: Address,
        aligned: bool,
    },
    /// VEX packed register moves. An XMM name identifies the same-numbered
    /// YMM register; a 128-bit write zeros its upper half.
    CopyVector {
        destination: Xmm,
        source: Xmm,
        width: VectorWidth,
    },
    LoadVector {
        destination: Xmm,
        address: Address,
        width: VectorWidth,
        aligned: bool,
    },
    StoreVector {
        source: Xmm,
        address: Address,
        width: VectorWidth,
        aligned: bool,
    },
    ZeroVector {
        destination: Xmm,
    },
    ZeroVectorUpper,
    ZeroVectors,
    LoadMxcsr {
        address: Address,
    },
    StoreMxcsr {
        address: Address,
    },
    ConditionalMove {
        destination: Register,
        source: Location,
        condition: Condition,
    },
    SetCondition {
        destination: Location,
        condition: Condition,
    },
    Address {
        destination: Register,
        address: Address,
    },
    Update {
        destination: Location,
        operator: Alu,
        source: Value,
        flags: FlagEffects,
    },
    Compare {
        left: Value,
        operator: Alu,
        right: Value,
        flags: FlagEffects,
    },
    /// Signed product truncated to the destination width. CF and OF mark
    /// signed overflow. PF, AF, ZF and SF become undefined.
    Multiply {
        destination: Register,
        left: Value,
        right: Value,
    },
    /// One-operand multiply with an implicit accumulator input and a
    /// double-width result. CF and OF mark whether the product fits one half.
    WideMultiply {
        factor: Location,
        signed: bool,
    },
    /// Copy the accumulator's sign into the high half of the dividend.
    SignExtendDividend {
        width: Width,
    },
    /// Signed double-width division. Writes the implicit quotient and
    /// remainder registers and leaves arithmetic flags undefined.
    SignedDivide {
        divisor: Location,
    },
    /// Unsigned double-width division. Writes the implicit quotient and
    /// remainder registers and leaves arithmetic flags undefined.
    UnsignedDivide {
        divisor: Location,
    },
    /// Copy a register bit selected modulo its width to CF. The portable
    /// model leaves the other arithmetic flags unknown.
    BitTest {
        base: Register,
        bit: Value,
    },
    /// Index of the lowest set bit, with ZF indicating a zero source.
    /// The portable result is undefined when the source is zero.
    BitScanForward {
        destination: Register,
        source: Location,
    },
    /// Index of the highest set bit, with ZF indicating a zero source.
    /// The portable result is undefined when the source is zero.
    BitScanReverse {
        destination: Register,
        source: Location,
    },
    /// Complement a register bit selected modulo its width. CF gets the old
    /// bit, ZF is preserved, and PF, AF, SF and OF become undefined.
    BitComplement {
        destination: Register,
        bit: Value,
    },
    /// Clear a register bit selected modulo its width, with the same flag
    /// effects as bit complement.
    BitReset {
        destination: Register,
        bit: Value,
    },
    /// Set a register bit selected modulo its width and copy the old bit
    /// to CF. The portable model leaves the other arithmetic flags unknown.
    BitSet {
        destination: Register,
        bit: Value,
    },
    /// Negate a fixed-width operand with the arithmetic flags of zero minus
    /// the original operand.
    Negate {
        destination: Location,
    },
    /// ADC or SBB. Read CF with the two operands, then write the result and
    /// all six arithmetic flags.
    CarryArithmetic {
        destination: Location,
        operator: CarryOp,
        source: Value,
    },
    /// Rewrite the bits of a register in place without reading or changing
    /// flags: complement them (NOT) or reverse the byte order (BSWAP). A byte
    /// swap is defined only for 32- and 64-bit registers.
    BitNot {
        destination: Register,
        #[serde(default, skip_serializing_if = "BitwiseUnary::is_not")]
        operator: BitwiseUnary,
    },
    /// Shift or rotate by a masked count `c`. A masked count of zero writes
    /// the unchanged destination and leaves every flag as it was.
    ///
    /// Otherwise a shift sets CF to the last bit shifted out (undefined once
    /// `c` reaches the width, which only 8- and 16-bit operands allow), OF
    /// only for `c == 1`, PF/ZF/SF from the result, and leaves AF undefined.
    /// A rotate uses `c` modulo the width, sets CF from the bit that wrapped
    /// around and OF only for `c == 1`, and keeps PF, AF, ZF and SF.
    Shift {
        destination: Location,
        operator: Shift,
        count: ShiftCount,
    },
    /// BMI2 SHLX, SHRX or SARX. The count reads the low byte of the encoded
    /// GPR and is masked to the destination width. No flags are modified.
    FlaglessShift {
        destination: Register,
        source: Location,
        operator: Shift,
        count: Register,
    },
    /// BMI2 RORX rotates the source right by an already masked immediate.
    /// A zero count still reads the source and writes the destination.
    FlaglessRotateRight {
        destination: Register,
        source: Location,
        count: u8,
    },
    /// SHLD or SHRD writes the destination using bits from the source.
    /// A masked count of zero preserves the flags and still requires a
    /// destination write. Counts above a 16-bit operand's width are undefined.
    DoubleShift {
        destination: Location,
        source: Register,
        direction: DoubleShiftDirection,
        count: ShiftCount,
    },
    /// RCL or RCR rotates the destination and CF as one value. The memory
    /// form requires a write even when the effective distance is zero.
    CarryRotate {
        destination: Location,
        direction: CarryRotateDirection,
        count: ShiftCount,
    },
    /// CLC, STC or CMC updates only CF.
    CarryControl {
        control: CarryControl,
    },
    Push {
        source: Register,
    },
    Pop {
        destination: Register,
    },
    Jump {
        target: Target,
    },
    Branch {
        condition: Condition,
        target_va: u64,
        fallthrough_va: u64,
    },
    /// Near call: pushes the return VA and transfers control to the target.
    Call {
        target: Target,
        return_va: u64,
    },
    /// Near return: pops the return VA and adjusts RSP by the extra byte count.
    Return {
        stack_adjust: u16,
    },
    /// No instruction effects can be assumed. A known direct destination is
    /// retained as evidence, including when the operation changes control flow.
    Unknown {
        mnemonic: String,
        direct_target: Option<u64>,
    },
}

/// The implicit low and high registers for one-operand multiplication and
/// division.
pub(crate) fn accumulator_halves(width: Width) -> (Register, Register) {
    let part = match width {
        Width::W8 => RegisterPart::Low8,
        Width::W16 => RegisterPart::Low16,
        Width::W32 => RegisterPart::Low32,
        Width::W64 => RegisterPart::Full64,
    };
    let low = Register {
        parent: Gpr::Rax,
        part,
    };
    let high = if width == Width::W8 {
        Register {
            parent: Gpr::Rax,
            part: RegisterPart::High8,
        }
    } else {
        Register {
            parent: Gpr::Rdx,
            part,
        }
    };
    (low, high)
}
