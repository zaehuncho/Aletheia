//! Backward register and flag liveness over the native IR, with a report-only
//! junk finder.
//!
//! [`effects`] gives each [`Operation`] a use set, a may-def set, and a kill
//! (must-def) set. A [`RegSet`] tracks the 16 general-purpose registers in four
//! lanes each (bits 0-7, 8-15, 16-31, and 32-63), which represents every
//! [`RegisterPart`] exactly: a 32-bit write kills all four lanes because Win64
//! zero-extends it, while 8- and 16-bit writes kill only their own lanes. The
//! six arithmetic flags are separate bits, so `FlagEffects` and each
//! `Condition` contribute exactly the flags they write or read. XMM, vector,
//! mask, and MXCSR state is not tracked; an operation that writes it is marked
//! [`Effects::untracked`]. Memory is not tracked either: an operation that
//! writes memory never counts as dead, and stack-slot liveness is left to
//! T03-M3.
//!
//! [`Liveness`] solves the backward problem over a `flow::Layout` with a
//! bounded worklist. It is conservative in these places:
//! - A call or an `Unknown` operation makes every register lane and flag live
//!   before it.
//! - An unresolved indirect transfer, or an edge to an address outside the
//!   decoded function (a tail jump or a fall-through off the end), makes
//!   everything live after it.
//! - A near return makes the Win64 return set live: RAX, RSP, and the
//!   non-volatile registers. Flags and volatile registers are dead there.
//!   [`Liveness::compute_with_exit`] takes another set.
//! - A jump-table selector capture reads the selector register, as the
//!   evaluator does.
//!
//! [`find_junk`] lists reachable operations whose every write is dead, and
//! balanced `push r ... pop r` pairs. It edits nothing; T03-M3 wraps it as a
//! pass whose rewrites are validated.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "T03-M3 (junk pass) and T04-P6 (variable recovery) consume this module"
    )
)]

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, FlagEffects, Function, Gpr, Instruction, Location,
    MaskLocation, Operation, PackedLocation, Register, RegisterPart, RepeatByteOperator,
    ScalarLocation, ShiftCount, Source, Target, Value, accumulator_halves,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Worklist work units (node visits plus predecessor updates) before
/// [`Liveness`] gives up and treats everything as live. The solver needs at
/// most about 71 units per instruction and edge, so only very large inputs
/// reach it.
const MAX_WORK: u64 = 1 << 25;
/// Work units between cancellation checks.
const CANCEL_INTERVAL: u64 = 256;
/// Instructions scanned after a `push` while looking for its `pop`.
const MAX_PAIR_SPAN: usize = 64;

const LANES_PER_GPR: u32 = 4;
const GPR_LANES: u64 = 0b1111;
const UPPER_LANE: u64 = 0b1000;
const FLAG_BITS: u8 = 0b11_1111;

const GPRS: [Gpr; 16] = [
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

const ALL_FLAGS: [Flag; 6] = [
    Flag::Carry,
    Flag::Parity,
    Flag::Auxiliary,
    Flag::Zero,
    Flag::Sign,
    Flag::Overflow,
];

const RSP: Register = Register {
    parent: Gpr::Rsp,
    part: RegisterPart::Full64,
};

/// One arithmetic flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flag {
    Carry,
    Parity,
    Auxiliary,
    Zero,
    Sign,
    Overflow,
}

impl Flag {
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A set of general-purpose register lanes and arithmetic flags.
///
/// Each register has four lanes: bits 0-7, 8-15, 16-31, and 32-63.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RegSet {
    lanes: u64,
    flags: u8,
}

impl RegSet {
    pub const EMPTY: Self = Self { lanes: 0, flags: 0 };
    pub const ALL: Self = Self {
        lanes: u64::MAX,
        flags: FLAG_BITS,
    };
    /// All six arithmetic flags and no register.
    pub const FLAGS: Self = Self {
        lanes: 0,
        flags: FLAG_BITS,
    };
    /// State a Win64 caller can observe after a near return: RAX, RSP, and the
    /// non-volatile registers RBX, RBP, RSI, RDI, and R12-R15.
    pub const WIN64_RETURN: Self = Self::gpr(Gpr::Rax)
        .union(Self::gpr(Gpr::Rbx))
        .union(Self::gpr(Gpr::Rsp))
        .union(Self::gpr(Gpr::Rbp))
        .union(Self::gpr(Gpr::Rsi))
        .union(Self::gpr(Gpr::Rdi))
        .union(Self::gpr(Gpr::R12))
        .union(Self::gpr(Gpr::R13))
        .union(Self::gpr(Gpr::R14))
        .union(Self::gpr(Gpr::R15));

    /// Every lane of one register.
    pub const fn gpr(gpr: Gpr) -> Self {
        Self::lanes_of(gpr, GPR_LANES)
    }

    /// The lanes a read of this register view observes.
    pub const fn register(register: Register) -> Self {
        Self::lanes_of(register.parent, read_lanes(register.part))
    }

    /// The lanes a write of this register view replaces. A 32-bit write
    /// replaces the whole register.
    pub const fn register_write(register: Register) -> Self {
        Self::lanes_of(register.parent, write_lanes(register.part))
    }

    pub const fn flag(flag: Flag) -> Self {
        Self {
            lanes: 0,
            flags: flag.bit(),
        }
    }

    /// The flags a condition code reads.
    pub const fn condition(condition: Condition) -> Self {
        let carry = Flag::Carry.bit();
        let parity = Flag::Parity.bit();
        let zero = Flag::Zero.bit();
        let sign = Flag::Sign.bit();
        let overflow = Flag::Overflow.bit();
        let flags = match condition {
            Condition::Overflow | Condition::NoOverflow => overflow,
            Condition::Below | Condition::AboveOrEqual => carry,
            Condition::Equal | Condition::NotEqual => zero,
            Condition::BelowOrEqual | Condition::Above => carry | zero,
            Condition::Sign | Condition::NoSign => sign,
            Condition::Parity | Condition::NoParity => parity,
            Condition::Less | Condition::GreaterOrEqual => sign | overflow,
            Condition::LessOrEqual | Condition::Greater => zero | sign | overflow,
        };
        Self { lanes: 0, flags }
    }

    pub const fn union(self, other: Self) -> Self {
        Self {
            lanes: self.lanes | other.lanes,
            flags: self.flags | other.flags,
        }
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self {
            lanes: self.lanes & other.lanes,
            flags: self.flags & other.flags,
        }
    }

    pub const fn difference(self, other: Self) -> Self {
        Self {
            lanes: self.lanes & !other.lanes,
            flags: self.flags & !other.flags,
        }
    }

    pub const fn is_empty(self) -> bool {
        self.lanes == 0 && self.flags == 0
    }

    pub const fn intersects(self, other: Self) -> bool {
        !self.intersection(other).is_empty()
    }

    /// Whether `other` is a subset of this set.
    pub const fn contains(self, other: Self) -> bool {
        other.difference(self).is_empty()
    }

    /// Whether any lane of `gpr` is in the set. This is the per-register
    /// column test that `flow::Ssa` columns use.
    pub const fn contains_gpr(self, gpr: Gpr) -> bool {
        self.intersects(Self::gpr(gpr))
    }

    /// Whether every lane a read of `register` observes is in the set.
    pub const fn covers(self, register: Register) -> bool {
        self.contains(Self::register(register))
    }

    pub const fn contains_flag(self, flag: Flag) -> bool {
        self.flags & flag.bit() != 0
    }

    /// Whether any flag is in the set. This is the `flow::Ssa` flags column test.
    pub const fn has_flags(self) -> bool {
        self.flags != 0
    }

    /// Registers with at least one lane in the set, in encoding order.
    pub fn gprs(self) -> impl Iterator<Item = Gpr> {
        GPRS.into_iter().filter(move |&gpr| self.contains_gpr(gpr))
    }

    /// Flags in the set, in the order CF, PF, AF, ZF, SF, OF.
    pub fn flags(self) -> impl Iterator<Item = Flag> {
        ALL_FLAGS
            .into_iter()
            .filter(move |&flag| self.contains_flag(flag))
    }

    const fn lanes_of(gpr: Gpr, lanes: u64) -> Self {
        Self {
            lanes: lanes << (gpr as u32 * LANES_PER_GPR),
            flags: 0,
        }
    }
}

const fn read_lanes(part: RegisterPart) -> u64 {
    match part {
        RegisterPart::Low8 => 0b0001,
        RegisterPart::High8 => 0b0010,
        RegisterPart::Low16 => 0b0011,
        RegisterPart::Low32 => 0b0111,
        RegisterPart::Full64 => GPR_LANES,
    }
}

const fn write_lanes(part: RegisterPart) -> u64 {
    match part {
        RegisterPart::Low8 => 0b0001,
        RegisterPart::High8 => 0b0010,
        RegisterPart::Low16 => 0b0011,
        RegisterPart::Low32 | RegisterPart::Full64 => GPR_LANES,
    }
}

const fn flags_written(effects: FlagEffects) -> RegSet {
    match effects {
        // Logical operations leave AF undefined. An undefined result still
        // replaces the old value, so it counts as a write.
        FlagEffects::Arithmetic | FlagEffects::Logical => RegSet::FLAGS,
        FlagEffects::PreserveCarry => RegSet::FLAGS.difference(RegSet::flag(Flag::Carry)),
    }
}

const fn address_registers(address: Address) -> RegSet {
    let lanes = match address.width {
        AddressWidth::W32 => read_lanes(RegisterPart::Low32),
        AddressWidth::W64 => GPR_LANES,
    };
    let mut set = RegSet::EMPTY;
    if let Some(base) = address.base {
        set = set.union(RegSet::lanes_of(base, lanes));
    }
    if let Some(index) = address.index {
        set = set.union(RegSet::lanes_of(index, lanes));
    }
    set
}

/// Where control goes after an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Continues at the next instruction.
    Next,
    /// A jump or conditional branch. The function's CFG lists the targets.
    Transfer,
    /// A near return to the caller.
    Return,
    /// A call or an operation with unknown effects. Everything is live before it.
    Barrier,
}

/// The register and flag effects of one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effects {
    /// Lanes and flags the operation may read, including address registers.
    pub uses: RegSet,
    /// Lanes and flags the operation may write, including writes that leave
    /// a flag undefined.
    pub defs: RegSet,
    /// Lanes and flags every execution overwrites. A subset of `defs`; a
    /// conditional move kills less than it defines.
    pub kills: RegSet,
    pub reads_memory: bool,
    pub writes_memory: bool,
    /// The operation writes XMM, vector, mask, or MXCSR state, or can fault for
    /// a reason other than a memory access (division).
    pub untracked: bool,
    pub control: Control,
}

impl Effects {
    const NONE: Self = Self {
        uses: RegSet::EMPTY,
        defs: RegSet::EMPTY,
        kills: RegSet::EMPTY,
        reads_memory: false,
        writes_memory: false,
        untracked: false,
        control: Control::Next,
    };

    const BARRIER: Self = Self {
        uses: RegSet::ALL,
        defs: RegSet::ALL,
        kills: RegSet::EMPTY,
        reads_memory: true,
        writes_memory: true,
        untracked: true,
        control: Control::Barrier,
    };

    fn read(&mut self, set: RegSet) {
        self.uses = self.uses.union(set);
    }

    fn write(&mut self, set: RegSet) {
        self.defs = self.defs.union(set);
        self.kills = self.kills.union(set);
    }

    fn read_register(&mut self, register: Register) {
        self.read(RegSet::register(register));
    }

    fn write_register(&mut self, register: Register) {
        self.write(RegSet::register_write(register));
    }

    fn read_memory_at(&mut self, address: Address) {
        self.read(address_registers(address));
        self.reads_memory = true;
    }

    fn write_memory_at(&mut self, address: Address) {
        self.read(address_registers(address));
        self.writes_memory = true;
    }

    fn read_location(&mut self, location: Location) {
        match location {
            Location::Register { register } => self.read_register(register),
            Location::Memory { address, .. } => self.read_memory_at(address),
        }
    }

    fn write_location(&mut self, location: Location) {
        match location {
            Location::Register { register } => self.write_register(register),
            Location::Memory { address, .. } => self.write_memory_at(address),
        }
    }

    fn read_value(&mut self, value: Value) {
        if let Value::Read { location } = value {
            self.read_location(location);
        }
    }

    fn read_scalar(&mut self, location: ScalarLocation) {
        if let ScalarLocation::Memory { address } = location {
            self.read_memory_at(address);
        }
    }

    fn write_scalar(&mut self, location: ScalarLocation) {
        match location {
            ScalarLocation::Memory { address } => self.write_memory_at(address),
            ScalarLocation::Xmm { .. } => self.untracked = true,
        }
    }

    fn read_packed(&mut self, location: PackedLocation) {
        if let PackedLocation::Memory { address } = location {
            self.read_memory_at(address);
        }
    }

    fn write_packed(&mut self, location: PackedLocation) {
        match location {
            PackedLocation::Memory { address } => self.write_memory_at(address),
            PackedLocation::Register { .. } => self.untracked = true,
        }
    }
}

/// `xor r, r` and `sub r, r` (and `cmp r, r`) produce a constant without
/// reading the register, as `evaluate` models them.
fn zeroing_idiom(operator: Alu, left: Value, right: Value) -> bool {
    matches!(operator, Alu::Xor | Alu::Subtract)
        && left == right
        && matches!(
            left,
            Value::Read {
                location: Location::Register { .. }
            }
        )
}

/// The use, def, and kill sets of one operation, following `ir::evaluate`.
pub fn effects(operation: &Operation) -> Effects {
    let mut effects = Effects::NONE;
    match *operation {
        Operation::Nop => {}
        Operation::Move {
            destination,
            source,
            ..
        } => {
            effects.read_value(source);
            effects.write_location(destination);
        }
        Operation::ScalarMove {
            destination,
            source,
            ..
        } => {
            effects.read_scalar(source);
            effects.write_scalar(destination);
        }
        Operation::BitsToXmm { source, .. }
        | Operation::SignedToScalar { source, .. }
        | Operation::UnsignedToScalar { source, .. }
        | Operation::IntegerToHalf { source, .. } => {
            effects.read_location(source);
            effects.untracked = true;
        }
        Operation::XmmToBits { destination, .. } => effects.write_location(destination),
        Operation::LoadAvxScalar { address, .. }
        | Operation::LoadXmm { address, .. }
        | Operation::LoadVector { address, .. }
        | Operation::LoadMxcsr { address } => {
            effects.read_memory_at(address);
            effects.untracked = true;
        }
        Operation::StoreXmm { address, .. }
        | Operation::StoreVector { address, .. }
        | Operation::StoreMxcsr { address } => effects.write_memory_at(address),
        Operation::ScalarArithmetic { source, .. }
        | Operation::ScalarSqrt { source, .. }
        | Operation::AvxScalarArithmetic { source, .. }
        | Operation::AvxScalarSqrt { source, .. }
        | Operation::ConvertScalar { source, .. } => {
            effects.read_scalar(source);
            effects.untracked = true;
        }
        Operation::ScalarCompare { right, .. } => {
            effects.read_scalar(right);
            effects.write(RegSet::FLAGS);
            effects.untracked = true;
        }
        Operation::ScalarToSigned {
            destination,
            source,
            ..
        }
        | Operation::ScalarToUnsigned {
            destination,
            source,
            ..
        }
        | Operation::HalfToInteger {
            destination,
            source,
            ..
        } => {
            effects.read_scalar(source);
            effects.write_register(destination);
            effects.untracked = true;
        }
        Operation::PackedDword { source, .. }
        | Operation::AvxPackedArithmetic { source, .. }
        | Operation::AvxPackedSqrt { source, .. }
        | Operation::PackedConvert { source, .. }
        | Operation::WidenF16 { source, .. }
        | Operation::EstimateFloat { source, .. }
        | Operation::PackedHalfInteger { source, .. }
        | Operation::EvexPackedUnsigned { source, .. }
        | Operation::FusedMultiplyAdd { third: source, .. }
        | Operation::EvexFusedMultiplyAdd { third: source, .. }
        | Operation::FloatMaskCompare { rhs: source, .. } => {
            effects.read_packed(source);
            effects.untracked = true;
        }
        Operation::NarrowF16 { destination, .. } => {
            effects.write_packed(destination);
            effects.untracked = true;
        }
        Operation::MoveMask {
            destination,
            source,
            ..
        } => {
            match source {
                MaskLocation::Gpr { register } => effects.read_register(register),
                MaskLocation::Memory { address } => effects.read_memory_at(address),
                MaskLocation::Register { .. } => {}
            }
            match destination {
                MaskLocation::Gpr { register } => effects.write_register(register),
                MaskLocation::Memory { address } => effects.write_memory_at(address),
                MaskLocation::Register { .. } => effects.untracked = true,
            }
        }
        Operation::CopyLow64BitsXmm { .. }
        | Operation::MergeAvxScalar { .. }
        | Operation::ZeroXmm { .. }
        | Operation::CopyXmm { .. }
        | Operation::ShiftXmmBytesRight { .. }
        | Operation::CopyVector { .. }
        | Operation::ZeroVector { .. }
        | Operation::ZeroVectorUpper
        | Operation::ZeroVectors => effects.untracked = true,
        Operation::ConditionalMove {
            destination,
            source,
            condition,
        } => {
            effects.read_location(source);
            effects.read(RegSet::condition(condition));
            // The old value survives when the condition is false.
            effects.read_register(destination);
            effects.defs = effects.defs.union(RegSet::register_write(destination));
            if destination.part == RegisterPart::Low32 {
                // A 32-bit CMOVcc clears bits 32-63 even when it does not move.
                effects.kills = effects
                    .kills
                    .union(RegSet::lanes_of(destination.parent, UPPER_LANE));
            }
        }
        Operation::SetCondition {
            destination,
            condition,
        } => {
            effects.read(RegSet::condition(condition));
            effects.write_location(destination);
        }
        Operation::Address {
            destination,
            address,
        } => {
            effects.read(address_registers(address));
            effects.write_register(destination);
        }
        Operation::Update {
            destination,
            operator,
            source,
            flags,
        } => {
            if !zeroing_idiom(
                operator,
                Value::Read {
                    location: destination,
                },
                source,
            ) {
                effects.read_location(destination);
                effects.read_value(source);
            }
            effects.write_location(destination);
            effects.write(flags_written(flags));
        }
        Operation::Compare {
            left,
            operator,
            right,
            flags,
        } => {
            if !zeroing_idiom(operator, left, right) {
                effects.read_value(left);
                effects.read_value(right);
            }
            effects.write(flags_written(flags));
        }
        Operation::Multiply {
            destination,
            left,
            right,
        } => {
            effects.read_value(left);
            effects.read_value(right);
            effects.write_register(destination);
            effects.write(RegSet::FLAGS);
        }
        Operation::WideMultiply { factor, .. } => {
            let (low, high) = accumulator_halves(factor.width());
            effects.read_register(low);
            effects.read_location(factor);
            effects.write_register(low);
            effects.write_register(high);
            effects.write(RegSet::FLAGS);
        }
        Operation::SignExtendDividend { width } => {
            let (low, high) = accumulator_halves(width);
            effects.read_register(low);
            effects.write_register(high);
        }
        Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
            let (low, high) = accumulator_halves(divisor.width());
            effects.read_register(low);
            effects.read_register(high);
            effects.read_location(divisor);
            effects.write_register(low);
            effects.write_register(high);
            effects.write(RegSet::FLAGS);
            effects.untracked = true;
        }
        Operation::BitTest { base, bit } => {
            effects.read_register(base);
            effects.read_value(bit);
            // Keep earlier ZF definitions live for CPUs that preserve ZF.
            effects.write(RegSet::FLAGS.difference(RegSet::flag(Flag::Zero)));
            effects.defs = effects.defs.union(RegSet::flag(Flag::Zero));
        }
        Operation::BitScanForward {
            destination,
            source,
        }
        | Operation::BitScanReverse {
            destination,
            source,
        } => {
            effects.read_location(source);
            // Some hosts preserve the old destination on zero.
            effects.defs = effects.defs.union(RegSet::register_write(destination));
            effects.write(RegSet::FLAGS);
        }
        Operation::BitComplement { destination, bit }
        | Operation::BitReset { destination, bit }
        | Operation::BitSet { destination, bit } => {
            effects.read_register(destination);
            effects.read_value(bit);
            effects.write_register(destination);
            // CF gets the old bit. ZF may be preserved by BTS, so its reaching
            // definition stays live even though its portable value is unknown.
            effects.write(RegSet::FLAGS.difference(RegSet::flag(Flag::Zero)));
            if matches!(operation, Operation::BitSet { .. }) {
                effects.defs = effects.defs.union(RegSet::flag(Flag::Zero));
            }
        }
        Operation::BitNot { destination, .. } => {
            effects.read_register(destination);
            effects.write_register(destination);
        }
        Operation::Shift {
            destination,
            operator,
            count,
        } => {
            effects.read_location(destination);
            effects.write_location(destination);
            let flags = if operator.rotates() {
                RegSet::flag(Flag::Carry).union(RegSet::flag(Flag::Overflow))
            } else {
                RegSet::FLAGS
            };
            match count {
                ShiftCount::Immediate(0) => {}
                ShiftCount::Immediate(_) => effects.write(flags),
                ShiftCount::Cl => {
                    // A masked count of zero keeps every flag, so the flags
                    // are only a possible write and stay live across it.
                    effects.read_register(ShiftCount::REGISTER);
                    effects.defs = effects.defs.union(flags);
                }
            }
        }
        Operation::DoubleShift {
            destination,
            source,
            count,
            ..
        } => {
            effects.read_location(destination);
            effects.write_location(destination);
            if count != ShiftCount::Immediate(0) {
                effects.read_register(source);
                match count {
                    ShiftCount::Immediate(_) => effects.write(RegSet::FLAGS),
                    ShiftCount::Cl => {
                        effects.read_register(ShiftCount::REGISTER);
                        effects.defs = effects.defs.union(RegSet::FLAGS);
                    }
                }
            }
        }
        Operation::CarryRotate {
            destination, count, ..
        } => {
            effects.read_location(destination);
            effects.write_location(destination);
            let carry = RegSet::flag(Flag::Carry);
            let overflow = RegSet::flag(Flag::Overflow);
            match count {
                ShiftCount::Immediate(0) => {}
                ShiftCount::Immediate(count)
                    if ShiftCount::carry_rotation_distance(destination.width(), count) == 0 =>
                {
                    effects.write(overflow);
                }
                ShiftCount::Immediate(_) => {
                    effects.read(carry);
                    effects.write(carry.union(overflow));
                }
                ShiftCount::Cl => {
                    effects.read_register(ShiftCount::REGISTER);
                    effects.read(carry);
                    effects.defs = effects.defs.union(carry).union(overflow);
                }
            }
        }
        Operation::CarryControl { control } => {
            let carry = RegSet::flag(Flag::Carry);
            if control == crate::ir::CarryControl::Complement {
                effects.read(carry);
            }
            effects.write(carry);
        }
        Operation::FlaglessShift {
            destination,
            source,
            count,
            ..
        } => {
            effects.read_location(source);
            effects.read_register(count);
            effects.write_register(destination);
        }
        Operation::FlaglessRotateRight {
            destination,
            source,
            ..
        } => {
            effects.read_location(source);
            effects.write_register(destination);
        }
        Operation::Negate { destination } => {
            effects.read_location(destination);
            effects.write_location(destination);
            effects.write(RegSet::FLAGS);
        }
        Operation::CarryArithmetic {
            destination,
            operator,
            source,
        } => {
            if !operator.operands_cancel(destination, source) {
                effects.read_location(destination);
                effects.read_value(source);
            }
            effects.read(RegSet::flag(Flag::Carry));
            effects.write_location(destination);
            effects.write(RegSet::FLAGS);
        }
        Operation::SetDirection { .. } => effects.untracked = true,
        Operation::RepeatByte { operator } => {
            effects.read_register(RepeatByteOperator::COUNT);
            effects.read_register(RepeatByteOperator::DESTINATION);
            effects.read_register(operator.source());
            effects.write_register(RepeatByteOperator::COUNT);
            effects.defs = effects
                .defs
                .union(RegSet::register_write(RepeatByteOperator::DESTINATION));
            if operator == RepeatByteOperator::Copy {
                effects.reads_memory = true;
                effects.defs = effects
                    .defs
                    .union(RegSet::register_write(operator.source()));
            }
            effects.writes_memory = true;
            effects.untracked = true; // DF is outside the arithmetic flag set.
        }
        Operation::Push { source } => {
            effects.read_register(source);
            effects.read_register(RSP);
            effects.write_register(RSP);
            effects.writes_memory = true;
        }
        Operation::Pop { destination } => {
            effects.read_register(RSP);
            effects.write_register(RSP);
            effects.reads_memory = true;
            effects.write_register(destination);
        }
        Operation::Jump { target } => {
            if let Target::Indirect { location } = target {
                effects.read_location(location);
            }
            effects.control = Control::Transfer;
        }
        Operation::Branch { condition, .. } => {
            effects.read(RegSet::condition(condition));
            effects.control = Control::Transfer;
        }
        Operation::Return { .. } => {
            effects.read_register(RSP);
            effects.write_register(RSP);
            effects.reads_memory = true;
            effects.control = Control::Return;
        }
        Operation::Call { .. } | Operation::Unknown { .. } => return Effects::BARRIER,
    }
    effects
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// Every successor is a decoded instruction of the function.
    Successors,
    /// Control can leave the decoded function, so everything is live after it.
    Escapes,
    Return,
    Barrier,
}

struct Node {
    uses: RegSet,
    kills: RegSet,
    flow: Flow,
}

/// Backward liveness for every instruction of one function.
///
/// Indices are positions in `Function::instructions`, the same indices
/// `flow::Layout` and `flow::Ssa` use.
#[derive(Debug, Clone)]
pub struct Liveness {
    entry_va: u64,
    effects: Vec<Effects>,
    live_in: Vec<RegSet>,
    live_out: Vec<RegSet>,
    budget_exhausted: bool,
}

impl Liveness {
    /// Solve liveness with [`RegSet::WIN64_RETURN`] live at each near return.
    pub fn compute(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Self, Cancelled> {
        Self::compute_with_exit(layout, RegSet::WIN64_RETURN, cancel)
    }

    /// Solve liveness with `exit` live at each near return.
    pub fn compute_with_exit(
        layout: &Layout<'_>,
        exit: RegSet,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        solve(layout, exit, MAX_WORK, |_| None, cancel)
    }

    /// Use caller-proven effects for specific instructions in this analysis.
    pub(crate) fn compute_with_effects(
        layout: &Layout<'_>,
        exit: RegSet,
        override_effects: impl Fn(&Instruction) -> Option<Effects>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        solve(layout, exit, MAX_WORK, override_effects, cancel)
    }

    /// State live before instruction `at` executes. An index outside the
    /// function gives [`RegSet::ALL`].
    pub fn live_in(&self, at: usize) -> RegSet {
        self.live_in.get(at).copied().unwrap_or(RegSet::ALL)
    }

    /// State live after instruction `at` executes. An index outside the
    /// function gives [`RegSet::ALL`].
    pub fn live_out(&self, at: usize) -> RegSet {
        self.live_out.get(at).copied().unwrap_or(RegSet::ALL)
    }

    pub(crate) fn effects_at(&self, at: usize) -> Effects {
        self.effects.get(at).copied().unwrap_or(Effects::BARRIER)
    }

    /// The solver reached its work budget, and every set is [`RegSet::ALL`].
    pub fn budget_exhausted(&self) -> bool {
        self.budget_exhausted
    }

    fn saturated(entry_va: u64, effects: Vec<Effects>) -> Self {
        let len = effects.len();
        Self {
            entry_va,
            effects,
            live_in: vec![RegSet::ALL; len],
            live_out: vec![RegSet::ALL; len],
            budget_exhausted: true,
        }
    }
}

fn charge(work: &mut u64, max_work: u64, cancel: Cancellation<'_>) -> Result<bool, Cancelled> {
    *work += 1;
    if work.is_multiple_of(CANCEL_INTERVAL) {
        cancel.check()?;
    }
    Ok(*work <= max_work)
}

fn escapes(function: &Function, layout: &Layout<'_>, instruction: &Instruction) -> bool {
    let successors = function.successors(instruction);
    if successors.unresolved {
        return true;
    }
    let mut any = false;
    for va in successors.addresses() {
        if layout.index(va).is_none() {
            return true;
        }
        any = true;
    }
    !any
}

fn solve(
    layout: &Layout<'_>,
    exit: RegSet,
    max_work: u64,
    override_effects: impl Fn(&Instruction) -> Option<Effects>,
    cancel: Cancellation<'_>,
) -> Result<Liveness, Cancelled> {
    cancel.check()?;
    let function = layout.function;
    let len = function.instructions.len();
    let mut all_effects = Vec::with_capacity(len);
    let mut nodes = Vec::with_capacity(len);
    let mut live_out = Vec::with_capacity(len);
    let mut work = 0;
    for instruction in &function.instructions {
        charge(&mut work, u64::MAX, cancel)?;
        let effect =
            override_effects(instruction).unwrap_or_else(|| effects(&instruction.operation));
        let leaves = effect.control != Control::Return && escapes(function, layout, instruction);
        let flow = match effect.control {
            Control::Barrier => Flow::Barrier,
            Control::Return => Flow::Return,
            Control::Next | Control::Transfer if leaves => Flow::Escapes,
            Control::Next | Control::Transfer => Flow::Successors,
        };
        live_out.push(match flow {
            Flow::Return => exit,
            _ if leaves => RegSet::ALL,
            _ => RegSet::EMPTY,
        });
        nodes.push(Node {
            uses: effect.uses,
            kills: effect.kills,
            flow,
        });
        all_effects.push(effect);
    }
    // The evaluator reads a jump table's selector before the capture
    // instruction executes, whatever that instruction is.
    for table in &function.jump_tables {
        charge(&mut work, u64::MAX, cancel)?;
        if let Some(va) = table.selector_va()
            && let Some(index) = layout.index(va)
        {
            nodes[index].uses = nodes[index].uses.union(RegSet::register(table.selector));
        }
    }

    // Sets only grow, so each live-in changes at most once per tracked bit
    // (70 times) and the worklist terminates. Live-out accumulates the union
    // of the successors' live-in as each one changes.
    let mut work = 0;
    let mut live_in = vec![RegSet::EMPTY; len];
    let mut queued = vec![true; len];
    let mut queue: VecDeque<usize> = (0..len).rev().collect();
    while let Some(index) = queue.pop_front() {
        queued[index] = false;
        if !charge(&mut work, max_work, cancel)? {
            return Ok(Liveness::saturated(function.entry_va, all_effects));
        }
        let node = &nodes[index];
        let input = if node.flow == Flow::Barrier {
            RegSet::ALL
        } else {
            node.uses.union(live_out[index].difference(node.kills))
        };
        if input == live_in[index] {
            continue;
        }
        live_in[index] = input;
        for &predecessor in &layout.predecessors[index] {
            if !charge(&mut work, max_work, cancel)? {
                return Ok(Liveness::saturated(function.entry_va, all_effects));
            }
            let merged = live_out[predecessor].union(input);
            if merged != live_out[predecessor] {
                live_out[predecessor] = merged;
                if !queued[predecessor] {
                    queued[predecessor] = true;
                    queue.push_back(predecessor);
                }
            }
        }
    }
    Ok(Liveness {
        entry_va: function.entry_va,
        effects: all_effects,
        live_in,
        live_out,
        budget_exhausted: false,
    })
}

/// Junk candidates in one function. Nothing is edited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkReport {
    /// Reachable operations whose every register and flag write is dead.
    pub dead_writes: Vec<DeadWrite>,
    /// Balanced `push r ... pop r` pairs that can be removed together.
    pub push_pop_pairs: Vec<PushPopPair>,
    /// Liveness reached its work budget and treated everything as live, so no
    /// dead write is listed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub budget_exhausted: bool,
}

/// An operation that falls through, writes no memory and no untracked state,
/// and whose every written lane and flag is overwritten or dead before any
/// read on every path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadWrite {
    pub source: Source,
    /// Registers the operation writes, in encoding order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registers: Vec<Gpr>,
    /// Flags the operation writes, in the order CF, PF, AF, ZF, SF, OF.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<Flag>,
    /// The operation also reads memory, so removing it also removes a
    /// possible access fault.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_memory: bool,
}

/// A `push r` and the `pop r` that restores the same slot, in one straight
/// run with no other entry. Between them nothing reads or writes `r` or RSP,
/// accesses memory (other than nested balanced pushes and pops of other
/// registers), calls, branches, or changes untracked state. Reads below RSP
/// after the `pop` are not checked; Win64 has no red zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushPopPair {
    pub push: Source,
    pub pop: Source,
    pub register: Gpr,
}

#[derive(Debug, thiserror::Error)]
pub enum JunkError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("The liveness result was computed for a different function or before an edit.")]
    StaleLiveness,
}

/// List dead writes and balanced push/pop pairs among the instructions
/// reachable from the entry. `liveness` must come from this exact function.
pub fn find_junk(
    function: &Function,
    liveness: &Liveness,
    cancel: Cancellation<'_>,
) -> Result<JunkReport, JunkError> {
    cancel.check()?;
    if function.entry_va != liveness.entry_va
        || function.instructions.len() != liveness.effects.len()
    {
        return Err(JunkError::StaleLiveness);
    }
    let mut work = 0;
    for (instruction, recorded) in function.instructions.iter().zip(&liveness.effects) {
        charge(&mut work, u64::MAX, cancel)?;
        if effects(&instruction.operation) != *recorded {
            return Err(JunkError::StaleLiveness);
        }
    }
    let layout = Layout::new(function, cancel)?;
    let reachable = reachable(&layout, cancel)?;
    let mut anchors: Vec<u64> = function
        .jump_tables
        .iter()
        .flat_map(|table| {
            [
                Some(table.dispatch_va),
                table.compare_va,
                table.guard_va,
                table.stack_state.map(|state| state.load_va),
                table.stack_state.map(|state| state.capture_va),
            ]
        })
        .flatten()
        .collect();
    anchors.sort_unstable();
    anchors.dedup();

    let mut report = JunkReport {
        dead_writes: Vec::new(),
        push_pop_pairs: Vec::new(),
        budget_exhausted: liveness.budget_exhausted,
    };
    for (index, instruction) in function.instructions.iter().enumerate() {
        charge(&mut work, u64::MAX, cancel)?;
        if !reachable[index] {
            continue;
        }
        // Switch recovery cites these instructions as evidence; keep them.
        if anchors.binary_search(&instruction.source.va).is_err()
            && let Some(dead) = dead_write(
                instruction.source,
                liveness.effects[index],
                liveness.live_out[index],
            )
        {
            report.dead_writes.push(dead);
        }
        if let Operation::Push { source } = instruction.operation
            && let Some(pop) = balanced_pop(&layout, &liveness.effects, index, source)
        {
            report.push_pop_pairs.push(PushPopPair {
                push: instruction.source,
                pop: function.instructions[pop].source,
                register: source.parent,
            });
        }
    }
    Ok(report)
}

fn reachable(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Vec<bool>, Cancelled> {
    let mut seen = vec![false; layout.function.instructions.len()];
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(seen);
    };
    seen[entry] = true;
    let mut stack = vec![entry];
    let mut work = 0;
    while let Some(index) = stack.pop() {
        charge(&mut work, u64::MAX, cancel)?;
        for &next in layout.successors(index) {
            if !seen[next] {
                seen[next] = true;
                stack.push(next);
            }
        }
    }
    Ok(seen)
}

fn dead_write(source: Source, effect: Effects, live_out: RegSet) -> Option<DeadWrite> {
    // RSP writes (push, pop, stack adjustment) change the frame shape; the
    // pair finder and later frame-aware passes handle them.
    let removable = effect.control == Control::Next
        && !effect.writes_memory
        && !effect.untracked
        && !effect.defs.is_empty()
        && !effect.defs.contains_gpr(Gpr::Rsp)
        && !effect.defs.intersects(live_out);
    removable.then(|| DeadWrite {
        source,
        registers: effect.defs.gprs().collect(),
        flags: effect.defs.flags().collect(),
        reads_memory: effect.reads_memory,
    })
}

/// The index of the `pop` that restores the slot the `push` at `push` wrote.
fn balanced_pop(
    layout: &Layout<'_>,
    effects: &[Effects],
    push: usize,
    register: Register,
) -> Option<usize> {
    if register.parent == Gpr::Rsp || register.part != RegisterPart::Full64 {
        return None;
    }
    let function = layout.function;
    let saved = RegSet::gpr(register.parent);
    let rsp = RegSet::gpr(Gpr::Rsp);
    let later = function.instructions[push + 1..]
        .iter()
        .zip(&effects[push + 1..])
        .take(MAX_PAIR_SPAN);
    let mut depth = 0usize;
    for (offset, (instruction, &effect)) in later.enumerate() {
        let index = push + 1 + offset;
        if !layout.falls_through(index - 1)
            || layout.predecessors[index].as_slice() != [index - 1]
            || layout.va(index) == function.entry_va
        {
            return None;
        }
        match instruction.operation {
            Operation::Pop { destination } if depth == 0 => {
                return (destination == register).then_some(index);
            }
            Operation::Pop { destination } => {
                if destination.parent == register.parent || destination.parent == Gpr::Rsp {
                    return None;
                }
                depth -= 1;
            }
            Operation::Push { source } => {
                if source.parent == register.parent || source.parent == Gpr::Rsp {
                    return None;
                }
                depth += 1;
            }
            _ => {
                let touched = effect.uses.union(effect.defs);
                if effect.control != Control::Next
                    || effect.reads_memory
                    || effect.writes_memory
                    || effect.untracked
                    || touched.intersects(rsp)
                    || touched.intersects(saved)
                {
                    return None;
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::evaluate::{EvalError, Machine};
    use crate::ir::lift_function;
    use crate::switches::{Case, Encoding, JumpTable};

    const ENTRY: u64 = 0x1400_01000;
    const NEVER: Cancellation<'static> = Cancellation::NEVER;

    fn lift(bytes: &[u8]) -> Function {
        let decoded = crate::disasm::disassemble_linear(bytes, ENTRY, 64);
        lift_function(Some(0x1400_00000), ENTRY, &decoded, Vec::new(), NEVER).unwrap()
    }

    fn operation(bytes: &[u8]) -> Operation {
        lift(bytes).instructions[0].operation.clone()
    }

    fn solve_default(function: &Function) -> Liveness {
        let layout = Layout::new(function, NEVER).unwrap();
        Liveness::compute(&layout, NEVER).unwrap()
    }

    fn junk(function: &Function) -> JunkReport {
        find_junk(function, &solve_default(function), NEVER).unwrap()
    }

    fn dead_offsets(report: &JunkReport) -> Vec<u64> {
        report
            .dead_writes
            .iter()
            .map(|dead| dead.source.va - ENTRY)
            .collect()
    }

    fn pair_offsets(report: &JunkReport) -> Vec<(u64, u64, Gpr)> {
        report
            .push_pop_pairs
            .iter()
            .map(|pair| (pair.push.va - ENTRY, pair.pop.va - ENTRY, pair.register))
            .collect()
    }

    fn reg(parent: Gpr, part: RegisterPart) -> Register {
        Register { parent, part }
    }

    #[test]
    fn dead_add_whose_flags_are_read_later_is_kept() {
        // add eax,1; mov eax,2; jz +1; nop; ret
        let kept = lift(&[
            0x83, 0xc0, 0x01, 0xb8, 0x02, 0, 0, 0, 0x74, 0x01, 0x90, 0xc3,
        ]);
        assert_eq!(dead_offsets(&junk(&kept)), Vec::<u64>::new());
        // Without the jz, nothing reads the flags and EAX is overwritten.
        let dead = junk(&lift(&[0x83, 0xc0, 0x01, 0xb8, 0x02, 0, 0, 0, 0xc3]));
        assert_eq!(dead_offsets(&dead), [0]);
        assert_eq!(dead.dead_writes[0].registers, [Gpr::Rax]);
        assert_eq!(dead.dead_writes[0].flags, ALL_FLAGS);
        assert!(!dead.dead_writes[0].reads_memory);
    }

    #[test]
    fn overwritten_mov_is_reported_and_its_replacement_is_not() {
        // mov ecx,5; mov ecx,edx; mov eax,ecx; ret
        let report = junk(&lift(&[0xb9, 0x05, 0, 0, 0, 0x89, 0xd1, 0x89, 0xc8, 0xc3]));
        assert_eq!(dead_offsets(&report), [0]);
        assert_eq!(report.dead_writes[0].registers, [Gpr::Rcx]);
        assert!(report.dead_writes[0].flags.is_empty());
        assert!(report.push_pop_pairs.is_empty());
    }

    #[test]
    fn partial_writes_kill_only_their_lanes() {
        // mov rax,rcx; mov ax,1; ret: bits 16-63 of the first write survive.
        let low16 = junk(&lift(&[0x48, 0x89, 0xc8, 0x66, 0xb8, 0x01, 0x00, 0xc3]));
        assert!(low16.dead_writes.is_empty());
        // mov rax,rcx; mov eax,1; ret: a 32-bit write zero-extends.
        let low32 = junk(&lift(&[0x48, 0x89, 0xc8, 0xb8, 0x01, 0, 0, 0, 0xc3]));
        assert_eq!(dead_offsets(&low32), [0]);
        // mov ah,1; mov eax,2; ret
        let high8 = junk(&lift(&[0xb4, 0x01, 0xb8, 0x02, 0, 0, 0, 0xc3]));
        assert_eq!(dead_offsets(&high8), [0]);
        // mov eax,ecx; mov ah,1; ret: lanes 0, 2, and 3 of EAX's write are read.
        let under_high8 = junk(&lift(&[0x89, 0xc8, 0xb4, 0x01, 0xc3]));
        assert!(under_high8.dead_writes.is_empty());
    }

    #[test]
    fn return_set_follows_win64_unless_overridden() {
        // mov ecx,1; mov ebx,2; ret
        let function = lift(&[0xb9, 0x01, 0, 0, 0, 0xbb, 0x02, 0, 0, 0, 0xc3]);
        let report = junk(&function);
        assert_eq!(dead_offsets(&report), [0]);
        let layout = Layout::new(&function, NEVER).unwrap();
        let everything = Liveness::compute_with_exit(&layout, RegSet::ALL, NEVER).unwrap();
        assert!(
            find_junk(&function, &everything, NEVER)
                .unwrap()
                .dead_writes
                .is_empty()
        );
        let liveness = solve_default(&function);
        assert_eq!(liveness.live_out(2), RegSet::WIN64_RETURN);
        assert_eq!(
            RegSet::WIN64_RETURN.gprs().collect::<Vec<_>>(),
            [
                Gpr::Rax,
                Gpr::Rbx,
                Gpr::Rsp,
                Gpr::Rbp,
                Gpr::Rsi,
                Gpr::Rdi,
                Gpr::R12,
                Gpr::R13,
                Gpr::R14,
                Gpr::R15
            ]
        );
        assert!(!RegSet::WIN64_RETURN.has_flags());
    }

    #[test]
    fn a_call_makes_everything_live_before_it() {
        // mov ecx,1; call outside; mov ecx,2; mov eax,ecx; ret
        let call = lift(&[
            0xb9, 0x01, 0, 0, 0, 0xe8, 0x00, 0x10, 0, 0, 0xb9, 0x02, 0, 0, 0, 0x89, 0xc8, 0xc3,
        ]);
        let liveness = solve_default(&call);
        assert_eq!(liveness.live_in(1), RegSet::ALL);
        assert!(!liveness.live_out(1).contains_gpr(Gpr::Rcx));
        assert!(junk(&call).dead_writes.is_empty());
        // The same code with a five-byte nop in place of the call.
        let nop = lift(&[
            0xb9, 0x01, 0, 0, 0, 0x0f, 0x1f, 0x44, 0, 0, 0xb9, 0x02, 0, 0, 0, 0x89, 0xc8, 0xc3,
        ]);
        assert_eq!(nop.instructions[1].operation, Operation::Nop);
        assert_eq!(dead_offsets(&junk(&nop)), [0]);
    }

    #[test]
    fn unknown_operations_and_unresolved_or_outside_transfers_are_barriers() {
        // mov ecx,1; jmp rax
        let indirect = lift(&[0xb9, 0x01, 0, 0, 0, 0xff, 0xe0]);
        assert_eq!(solve_default(&indirect).live_in(1), RegSet::ALL);
        assert!(junk(&indirect).dead_writes.is_empty());
        // mov ecx,1; jmp outside
        let tail = lift(&[0xb9, 0x01, 0, 0, 0, 0xe9, 0x00, 0x10, 0, 0]);
        assert_eq!(solve_default(&tail).live_in(1), RegSet::ALL);
        assert!(junk(&tail).dead_writes.is_empty());
        // mov ecx,1; lzcnt eax,eax; ret
        let unknown = lift(&[0xb9, 0x01, 0, 0, 0, 0xf3, 0x0f, 0xbd, 0xc0, 0xc3]);
        assert!(matches!(
            unknown.instructions[1].operation,
            Operation::Unknown { .. }
        ));
        assert_eq!(solve_default(&unknown).live_in(1), RegSet::ALL);
        assert!(junk(&unknown).dead_writes.is_empty());
        // ret; mov ecx,1; ret: the dead mov is unreachable, so it is not listed.
        let unreachable = lift(&[0xc3, 0xb9, 0x01, 0, 0, 0, 0xc3]);
        assert!(junk(&unreachable).dead_writes.is_empty());
    }

    #[test]
    fn cmov_reads_only_the_flags_its_condition_names() {
        // cmp ecx,edx; inc r8d; cmovb eax,ecx; ret
        let below = lift(&[0x39, 0xd1, 0x41, 0xff, 0xc0, 0x0f, 0x42, 0xc1, 0xc3]);
        let liveness = solve_default(&below);
        assert_eq!(
            liveness.live_out(0).flags().collect::<Vec<_>>(),
            [Flag::Carry]
        );
        let report = find_junk(&below, &liveness, NEVER).unwrap();
        assert_eq!(dead_offsets(&report), [2]);
        assert_eq!(report.dead_writes[0].registers, [Gpr::R8]);
        assert_eq!(
            report.dead_writes[0].flags,
            [
                Flag::Parity,
                Flag::Auxiliary,
                Flag::Zero,
                Flag::Sign,
                Flag::Overflow
            ]
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["dead_writes"][0]["registers"],
            serde_json::json!(["r8"])
        );
        assert_eq!(
            json["dead_writes"][0]["flags"],
            serde_json::json!(["parity", "auxiliary", "zero", "sign", "overflow"])
        );
        assert!(json["dead_writes"][0].get("reads_memory").is_none());
        assert!(json.get("budget_exhausted").is_none());
        // cmovbe also reads ZF, which the inc writes.
        let below_or_equal = lift(&[0x39, 0xd1, 0x41, 0xff, 0xc0, 0x0f, 0x46, 0xc1, 0xc3]);
        let liveness = solve_default(&below_or_equal);
        assert_eq!(
            liveness.live_out(1).flags().collect::<Vec<_>>(),
            [Flag::Carry, Flag::Zero]
        );
        assert!(junk(&below_or_equal).dead_writes.is_empty());
    }

    #[test]
    fn loop_back_edge_reaches_a_fixpoint() {
        // 0: xor eax,eax; 2: xor edx,edx
        // 4: add eax,edx; 6: mov edx,ecx; 8: mov r8d,7; e: dec ecx; 10: jnz 4
        // 12: ret
        let function = lift(&[
            0x31, 0xc0, 0x31, 0xd2, 0x01, 0xd0, 0x89, 0xca, 0x41, 0xb8, 0x07, 0, 0, 0, 0xff, 0xc9,
            0x75, 0xf2, 0xc3,
        ]);
        let liveness = solve_default(&function);
        assert!(!liveness.budget_exhausted());
        // RDX and RCX reach the jnz only through the back edge.
        assert!(liveness.live_out(6).contains_gpr(Gpr::Rdx));
        assert!(liveness.live_out(6).contains_gpr(Gpr::Rcx));
        assert!(liveness.live_in(2).contains_gpr(Gpr::Rdx));
        assert_eq!(
            liveness.live_in(6).flags().collect::<Vec<_>>(),
            [Flag::Zero]
        );
        // mov edx,ecx feeds the next iteration's add; mov r8d,7 is never read.
        let report = find_junk(&function, &liveness, NEVER).unwrap();
        assert_eq!(dead_offsets(&report), [8]);
    }

    #[test]
    fn balanced_push_pop_pairs() {
        // push rbx; mov eax,ecx; pop rbx; ret
        let plain = junk(&lift(&[0x53, 0x89, 0xc8, 0x5b, 0xc3]));
        assert_eq!(pair_offsets(&plain), [(0, 3, Gpr::Rbx)]);
        // push rbx; push rsi; pop rsi; pop rbx; ret
        let nested = junk(&lift(&[0x53, 0x56, 0x5e, 0x5b, 0xc3]));
        assert_eq!(pair_offsets(&nested), [(0, 3, Gpr::Rbx), (1, 2, Gpr::Rsi)]);
        // push rbx; nop dword [rax+rax]; pop rbx; ret
        let nop = junk(&lift(&[0x53, 0x0f, 0x1f, 0x44, 0, 0, 0x5b, 0xc3]));
        assert_eq!(pair_offsets(&nop), [(0, 6, Gpr::Rbx)]);
        for kept in [
            // push rbx; mov rax,[rsp]; pop rbx; ret: reads the pushed slot.
            &[0x53, 0x48, 0x8b, 0x04, 0x24, 0x5b, 0xc3][..],
            // push rbx; call outside; pop rbx; ret
            &[0x53, 0xe8, 0x00, 0x10, 0, 0, 0x5b, 0xc3],
            // push rbx; mov ebx,1; pop rbx; ret: the pop restores a changed register.
            &[0x53, 0xbb, 0x01, 0, 0, 0, 0x5b, 0xc3],
            // push rbx; mov eax,ebx; pop rbx; ret: reads r in between.
            &[0x53, 0x89, 0xd8, 0x5b, 0xc3],
            // push rbx; pop rcx; ret
            &[0x53, 0x59, 0xc3],
            // push rbx; jmp next; pop rbx; ret
            &[0x53, 0xeb, 0x00, 0x5b, 0xc3],
            // push rbx; sub rsp,8; pop rbx; ret
            &[0x53, 0x48, 0x83, 0xec, 0x08, 0x5b, 0xc3],
        ] {
            let report = junk(&lift(kept));
            assert!(report.push_pop_pairs.is_empty(), "{kept:02x?}");
        }
    }

    #[test]
    fn a_read_of_the_pushed_slot_through_another_register_keeps_the_pair() {
        // mov rcx,rsp; push rbx; mov rax,[rcx-8]; pop rbx; ret
        // The load names neither RSP nor RBX, yet it reads the slot the push
        // wrote, so only the memory-read guard keeps the pair.
        let bytes = [0x48, 0x89, 0xe1, 0x53, 0x48, 0x8b, 0x41, 0xf8, 0x5b, 0xc3];
        let function = lift(&bytes);
        let load = effects(&function.instructions[2].operation);
        assert!(load.reads_memory);
        assert!(!load.uses.union(load.defs).contains_gpr(Gpr::Rsp));
        assert!(!load.uses.union(load.defs).contains_gpr(Gpr::Rbx));
        let report = junk(&function);
        assert!(report.push_pop_pairs.is_empty(), "{report:?}");

        // Removing the pair would change RAX: the load returns the pushed RBX.
        let rbx = 0x1122_3344_5566_7788;
        let values = [0, 0, 0, rbx, 0, 0];
        let original = observable(&function, machine(Machine::default(), &values, RegSet::ALL));
        let rax = RegSet::WIN64_RETURN
            .gprs()
            .position(|gpr| gpr == Gpr::Rax)
            .unwrap();
        assert_eq!(original.as_ref().map(|result| result[rax]), Ok(rbx));
        let mut removed = function.clone();
        for index in [1, 3] {
            removed.instructions[index].operation = Operation::Nop;
        }
        let without = observable(&removed, machine(Machine::default(), &values, RegSet::ALL));
        assert_eq!(without.map(|result| result[rax]), Ok(0));
    }

    #[test]
    fn an_edge_into_the_span_between_push_and_pop_keeps_the_pair() {
        for (bytes, push) in [
            // test ecx,ecx; jz L; push rbx; L: pop rbx; ret
            // On the jz path the pop has no push.
            (&[0x85, 0xc9, 0x74, 0x01, 0x53, 0x5b, 0xc3][..], 2),
            // test ecx,ecx; jz L; push rbx; L: mov eax,ecx; pop rbx; ret
            (&[0x85, 0xc9, 0x74, 0x01, 0x53, 0x89, 0xc8, 0x5b, 0xc3], 2),
        ] {
            let function = lift(bytes);
            assert!(matches!(
                function.instructions[push].operation,
                Operation::Push { .. }
            ));
            let report = junk(&function);
            assert!(report.push_pop_pairs.is_empty(), "{bytes:02x?} {report:?}");
            // The same straight-line code without the side entry is a pair.
            let mut entered_once = function.clone();
            entered_once.instructions[1].operation = Operation::Nop;
            assert_eq!(
                pair_offsets(&junk(&entered_once)),
                [(4, bytes.len() as u64 - 2, Gpr::Rbx)],
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn jump_table_selector_is_read_at_its_capture() {
        // 0: mov edx,1 (selector capture); 5: jmp rax (table); 7: ret; 8: ret
        let mut function = lift(&[0xba, 0x01, 0, 0, 0, 0xff, 0xe0, 0xc3, 0xc3]);
        let case = |index, target_va| Case {
            index,
            entry_va: ENTRY + 0x100 + u64::from(index) * 8,
            entry_rva: 0,
            file_offset: 0,
            bytes: Vec::new(),
            target_va,
            remap: None,
        };
        function.jump_tables.push(JumpTable {
            dispatch_va: ENTRY + 5,
            compare_va: Some(ENTRY),
            guard_va: None,
            default_va: None,
            stack_state: None,
            setup_capture_va: None,
            selector: reg(Gpr::Rcx, RegisterPart::Low32),
            table_va: ENTRY + 0x100,
            encoding: Encoding::PreferredVa64,
            cases: vec![case(0, ENTRY + 7), case(1, ENTRY + 8)],
            outside_loader_slots: false,
        });
        let liveness = solve_default(&function);
        // The table resolves the jump, so it is not a barrier.
        assert_eq!(
            liveness.live_in(1),
            RegSet::WIN64_RETURN.union(RegSet::gpr(Gpr::Rax))
        );
        assert!(
            liveness
                .live_in(0)
                .covers(reg(Gpr::Rcx, RegisterPart::Low32))
        );
        assert!(!liveness.live_in(0).contains_gpr(Gpr::Rdx));
        // mov edx,1 is dead, but switch recovery cites it, so it is kept.
        assert!(
            find_junk(&function, &liveness, NEVER)
                .unwrap()
                .dead_writes
                .is_empty()
        );
    }

    #[test]
    fn operation_effects_follow_the_evaluator() {
        let eax = reg(Gpr::Rax, RegisterPart::Low32);
        let al = reg(Gpr::Rax, RegisterPart::Low8);
        let ah = reg(Gpr::Rax, RegisterPart::High8);
        let ax = reg(Gpr::Rax, RegisterPart::Low16);
        let ecx = reg(Gpr::Rcx, RegisterPart::Low32);
        let edx = reg(Gpr::Rdx, RegisterPart::Low32);
        let rax = RegSet::gpr(Gpr::Rax);
        let rcx = RegSet::gpr(Gpr::Rcx);
        let rdx = RegSet::gpr(Gpr::Rdx);
        let rbx = RegSet::gpr(Gpr::Rbx);
        let rsp = RegSet::gpr(Gpr::Rsp);

        // xor eax,eax reads nothing.
        let xor = effects(&operation(&[0x31, 0xc0]));
        assert_eq!(xor.uses, RegSet::EMPTY);
        assert_eq!(xor.kills, rax.union(RegSet::FLAGS));
        assert_eq!(xor.defs, xor.kills);
        // cmp eax,eax reads nothing; test eax,eax reads the low 32 bits.
        let cmp = effects(&operation(&[0x39, 0xc0]));
        assert_eq!((cmp.uses, cmp.kills), (RegSet::EMPTY, RegSet::FLAGS));
        let test = effects(&operation(&[0x85, 0xc0]));
        assert!(test.uses.covers(eax) && !test.uses.contains(rax));
        // inc ecx keeps CF.
        let inc = effects(&operation(&[0xff, 0xc1]));
        assert!(!inc.kills.contains_flag(Flag::Carry) && inc.kills.contains_flag(Flag::Zero));
        // btc ecx,5 keeps ZF.
        let btc = effects(&operation(&[0x0f, 0xba, 0xf9, 0x05]));
        assert_eq!(
            btc.kills.flags().collect::<Vec<_>>(),
            [
                Flag::Carry,
                Flag::Parity,
                Flag::Auxiliary,
                Flag::Sign,
                Flag::Overflow
            ]
        );
        // bts eax, ecx reads both low dwords and zero-extends its result.
        let bts = effects(&operation(&[0x0f, 0xab, 0xc8]));
        assert_eq!(bts.uses, RegSet::register(eax).union(RegSet::register(ecx)));
        assert_eq!(bts.defs, rax.union(RegSet::FLAGS));
        assert_eq!(bts.kills, bts.defs.difference(RegSet::flag(Flag::Zero)));
        // lea rax,[rcx+rdx*2] reads registers, not memory, and no flags.
        let lea = effects(&operation(&[0x48, 0x8d, 0x04, 0x51]));
        assert_eq!(lea.uses, rcx.union(rdx));
        assert!(!lea.reads_memory && !lea.uses.has_flags() && !lea.kills.has_flags());
        // lea eax,[ecx+edx] reads only the low 32 bits of each.
        let lea32 = effects(&operation(&[0x67, 0x8d, 0x04, 0x11]));
        assert!(lea32.uses.covers(ecx) && lea32.uses.covers(edx));
        assert!(!lea32.uses.contains(rcx));
        // mov rax,[rbx]; mov [rbx],eax
        let load = effects(&operation(&[0x48, 0x8b, 0x03]));
        assert!(load.reads_memory && !load.writes_memory);
        assert_eq!((load.uses, load.kills), (rbx, rax));
        let store = effects(&operation(&[0x89, 0x03]));
        assert!(store.writes_memory && store.defs.is_empty());
        assert_eq!(store.uses, RegSet::register(eax).union(rbx));
        // div ecx reads EDX:EAX and the divisor, and can fault.
        let div = effects(&operation(&[0xf7, 0xf1]));
        assert!(div.untracked);
        assert_eq!(
            div.uses,
            RegSet::register(eax)
                .union(RegSet::register(edx))
                .union(RegSet::register(ecx))
        );
        assert_eq!(div.kills, rax.union(rdx).union(RegSet::FLAGS));
        // mul ecx
        let mul = effects(&operation(&[0xf7, 0xe1]));
        assert_eq!(mul.uses, RegSet::register(eax).union(RegSet::register(ecx)));
        assert_eq!(mul.kills, rax.union(rdx).union(RegSet::FLAGS));
        // cbw reads AL and writes AH.
        let cbw = effects(&operation(&[0x66, 0x98]));
        assert_eq!(cbw.uses, RegSet::register(al));
        assert_eq!(cbw.kills, RegSet::register(ah));
        // cmovb eax,ecx reads CF, ECX, and the old EAX, and always clears bits 32-63.
        let cmov = effects(&operation(&[0x0f, 0x42, 0xc1]));
        assert_eq!(cmov.uses.flags().collect::<Vec<_>>(), [Flag::Carry]);
        assert!(cmov.uses.covers(ecx) && cmov.uses.covers(eax));
        assert_eq!(cmov.defs, rax);
        assert!(cmov.kills.contains_gpr(Gpr::Rax) && !cmov.kills.intersects(RegSet::register(eax)));
        // setb al; mov ah,1
        let setb = effects(&operation(&[0x0f, 0x92, 0xc0]));
        assert_eq!(setb.uses, RegSet::flag(Flag::Carry));
        assert_eq!(setb.kills, RegSet::register(al));
        let mov_ah = effects(&operation(&[0xb4, 0x01]));
        assert!(mov_ah.kills.covers(ah) && !mov_ah.kills.covers(al));
        assert_eq!(RegSet::register_write(eax), rax);
        assert_eq!(RegSet::register_write(ax), RegSet::register(ax));
        // push rbx; ret; jmp rax; jz; call
        let push = effects(&operation(&[0x53]));
        assert!(push.writes_memory);
        assert_eq!((push.uses, push.kills), (rbx.union(rsp), rsp));
        let ret = effects(&operation(&[0xc3]));
        assert_eq!((ret.control, ret.uses), (Control::Return, rsp));
        let jump = effects(&operation(&[0xff, 0xe0]));
        assert_eq!((jump.control, jump.uses), (Control::Transfer, rax));
        let jz = effects(&operation(&[0x74, 0x00]));
        assert_eq!(jz.uses, RegSet::condition(Condition::Equal));
        assert!(jz.uses.has_flags() && jz.uses.gprs().next().is_none());
        let call = effects(&operation(&[0xe8, 0x00, 0x10, 0, 0]));
        assert_eq!(
            (call.control, call.uses, call.kills),
            (Control::Barrier, RegSet::ALL, RegSet::EMPTY)
        );
        // addss xmm0,[rcx] writes XMM; movd eax,xmm0 writes only EAX.
        let addss = effects(&operation(&[0xf3, 0x0f, 0x58, 0x01]));
        assert!(addss.untracked && addss.reads_memory && addss.defs.is_empty());
        assert_eq!(addss.uses, rcx);
        let movd = effects(&operation(&[0x66, 0x0f, 0x7e, 0xc0]));
        assert!(!movd.untracked);
        assert_eq!((movd.uses, movd.kills), (RegSet::EMPTY, rax));
    }

    #[test]
    fn condition_flags_match_the_architecture() {
        use Condition::*;
        let expected: [(Condition, &[Flag]); 16] = [
            (Overflow, &[Flag::Overflow]),
            (NoOverflow, &[Flag::Overflow]),
            (Below, &[Flag::Carry]),
            (AboveOrEqual, &[Flag::Carry]),
            (Equal, &[Flag::Zero]),
            (NotEqual, &[Flag::Zero]),
            (BelowOrEqual, &[Flag::Carry, Flag::Zero]),
            (Above, &[Flag::Carry, Flag::Zero]),
            (Sign, &[Flag::Sign]),
            (NoSign, &[Flag::Sign]),
            (Parity, &[Flag::Parity]),
            (NoParity, &[Flag::Parity]),
            (Less, &[Flag::Sign, Flag::Overflow]),
            (GreaterOrEqual, &[Flag::Sign, Flag::Overflow]),
            (LessOrEqual, &[Flag::Zero, Flag::Sign, Flag::Overflow]),
            (Greater, &[Flag::Zero, Flag::Sign, Flag::Overflow]),
        ];
        for (condition, flags) in expected {
            let set = RegSet::condition(condition);
            assert_eq!(set.flags().collect::<Vec<_>>(), flags, "{condition:?}");
            assert!(set.gprs().next().is_none());
        }
    }

    #[test]
    fn budget_cancellation_and_stale_inputs_fail_closed() {
        // mov ecx,5; mov ecx,edx; mov eax,ecx; ret
        let function = lift(&[0xb9, 0x05, 0, 0, 0, 0x89, 0xd1, 0x89, 0xc8, 0xc3]);
        let layout = Layout::new(&function, NEVER).unwrap();
        let starved = solve(&layout, RegSet::WIN64_RETURN, 2, |_| None, NEVER).unwrap();
        assert!(starved.budget_exhausted());
        assert_eq!(starved.live_in(0), RegSet::ALL);
        let report = find_junk(&function, &starved, NEVER).unwrap();
        assert!(report.budget_exhausted && report.dead_writes.is_empty());
        assert_eq!(
            serde_json::to_value(&report).unwrap()["budget_exhausted"],
            serde_json::json!(true)
        );

        let liveness = Liveness::compute(&layout, NEVER).unwrap();
        assert_eq!(liveness.live_in(99), RegSet::ALL);
        assert_eq!(liveness.live_out(99), RegSet::ALL);
        let always = || true;
        assert!(Liveness::compute(&layout, Cancellation::new(&always)).is_err());
        assert!(matches!(
            find_junk(&function, &liveness, Cancellation::new(&always)),
            Err(JunkError::Cancelled(_))
        ));

        let mut edited = function.clone();
        edited.instructions[0].operation = Operation::Nop;
        assert!(matches!(
            find_junk(&edited, &liveness, NEVER),
            Err(JunkError::StaleLiveness)
        ));
        let mut moved = function.clone();
        moved.entry_va += 1;
        assert!(matches!(
            find_junk(&moved, &liveness, NEVER),
            Err(JunkError::StaleLiveness)
        ));
    }

    #[test]
    fn mutated_code_never_panics_and_stays_within_budget() {
        let seed = [
            0x31, 0xc0, 0x31, 0xd2, 0x01, 0xd0, 0x89, 0xca, 0x41, 0xb8, 0x07, 0, 0, 0, 0xff, 0xc9,
            0x75, 0xf2, 0x53, 0x56, 0x5e, 0x39, 0xd1, 0x41, 0xff, 0xc0, 0x0f, 0x42, 0xc1, 0xe8,
            0x00, 0x10, 0, 0, 0x5b, 0xff, 0xe0, 0xc3,
        ];
        for bytes in crate::test_mutations::byte_mutations(&seed, 2048, 0x9e37_79b9_7f4a_7c15) {
            let function = lift(&bytes);
            let layout = Layout::new(&function, NEVER).unwrap();
            let liveness = Liveness::compute(&layout, NEVER).unwrap();
            assert!(!liveness.budget_exhausted());
            let report = find_junk(&function, &liveness, NEVER).unwrap();
            for dead in &report.dead_writes {
                let index = layout.index(dead.source.va).unwrap();
                let effect = effects(&function.instructions[index].operation);
                assert_eq!(effect.control, Control::Next);
                assert!(
                    effect
                        .defs
                        .intersection(liveness.live_out(index))
                        .is_empty()
                );
            }
            for pair in &report.push_pop_pairs {
                assert!(pair.push.va < pair.pop.va);
                assert!(pair.pop.va - pair.push.va <= 15 * MAX_PAIR_SPAN as u64);
            }
        }
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }

        fn pick(&mut self, items: &[u8]) -> u8 {
            items[self.below(items.len() as u64) as usize]
        }
    }

    /// EAX, ECX, EDX, EBX, ESI, EDI: no REX prefix, never RSP or RBP.
    const REGS: [u8; 6] = [0, 1, 2, 3, 6, 7];
    /// AL..BL, or AH..BH with the high-byte encodings.
    const BYTE_REGS: [u8; 4] = [0, 1, 2, 3];

    /// One instruction that falls through and touches the stack only through
    /// `mov r32,[rsp]`.
    fn simple(rng: &mut Rng) -> Vec<u8> {
        let r = rng.pick(&REGS);
        let s = rng.pick(&REGS);
        let b = rng.pick(&BYTE_REGS);
        let cc = rng.below(16) as u8;
        let imm = rng.next() as u32;
        let rm = 0xc0 | (s << 3) | r;
        let reg_rm = 0xc0 | (r << 3) | s;
        match rng.below(22) {
            0 => {
                let mut bytes = vec![0xb8 + r];
                bytes.extend(imm.to_le_bytes());
                bytes
            }
            1 => vec![0x01, rm],
            2 => vec![0x29, rm],
            3 => vec![0x31, rm],
            4 => vec![0x21, rm],
            5 => vec![0x09, rm],
            6 => vec![0x39, rm],
            7 => vec![0x85, rm],
            8 => vec![0x89, rm],
            9 => vec![0x48, 0x89, rm],
            10 => vec![0xff, 0xc0 | r],
            11 => vec![0xff, 0xc8 | r],
            12 => vec![0xb0 + b, imm as u8],
            13 => vec![0xb4 + b, imm as u8],
            14 => vec![0x66, 0xb8 + r, imm as u8, (imm >> 8) as u8],
            15 => vec![0x0f, 0x40 + cc, reg_rm],
            16 => vec![0x0f, 0x90 + cc, 0xc0 | b],
            17 => vec![0x8d, 0x40 | (r << 3) | s, imm as u8],
            18 => vec![
                0xc1,
                [0xe0, 0xe8, 0xf8][rng.below(3) as usize] | r,
                1 + (imm % 31) as u8,
            ],
            19 => vec![0x0f, 0xaf, reg_rm],
            20 => match rng.below(5) {
                0 => vec![0x99],
                1 => vec![0x48, 0x99],
                2 => vec![0x66, 0x98],
                3 => vec![0xf7, 0xe0 | s],
                _ => vec![0xf7, 0xd0 | r],
            },
            _ => match rng.below(2) {
                0 => vec![0x0f, 0xba, 0xf8 | r, imm as u8],
                _ => vec![0x8b, 0x04 | (r << 3), 0x24],
            },
        }
    }

    /// A balanced program: flags defined first, pushes and pops (some into a
    /// different register), short forward branches, and at most one bounded
    /// loop counted in R9D, which `simple` never touches.
    fn program(rng: &mut Rng) -> Vec<u8> {
        let mut bytes = vec![0x39, 0xc8];
        let mut pushed = Vec::new();
        let mut looped = false;
        for _ in 0..4 + rng.below(16) {
            match rng.below(12) {
                0 | 1 if pushed.len() < 4 => {
                    let r = rng.pick(&REGS);
                    bytes.push(0x50 + r);
                    pushed.push(r);
                }
                2 | 3 if !pushed.is_empty() => {
                    let r = pushed.pop().unwrap();
                    let into = if rng.below(4) == 0 {
                        rng.pick(&REGS)
                    } else {
                        r
                    };
                    bytes.push(0x58 + into);
                }
                4 => {
                    let mut block = Vec::new();
                    for _ in 0..1 + rng.below(3) {
                        block.extend(simple(rng));
                    }
                    bytes.push(0x70 + rng.below(16) as u8);
                    bytes.push(block.len() as u8);
                    bytes.extend(block);
                }
                5 if !looped => {
                    looped = true;
                    bytes.extend([0x41, 0xb9, 3, 0, 0, 0]);
                    let mut body = Vec::new();
                    for _ in 0..1 + rng.below(3) {
                        body.extend(simple(rng));
                    }
                    body.extend([0x41, 0xff, 0xc9]);
                    let back = -(body.len() as i32 + 2);
                    bytes.extend(body);
                    bytes.extend([0x75, back as u8]);
                }
                _ => bytes.extend(simple(rng)),
            }
        }
        while let Some(r) = pushed.pop() {
            bytes.push(0x58 + r);
        }
        bytes.push(0xc3);
        bytes
    }

    const STACK_BASE: u64 = 0x10_0000;
    const STACK_TOP: u64 = STACK_BASE + 0x800;
    const RETURN_VA: u64 = 0x5000;
    const INPUTS: [Gpr; 6] = [Gpr::Rax, Gpr::Rcx, Gpr::Rdx, Gpr::Rbx, Gpr::Rsi, Gpr::Rdi];

    fn machine(mut machine: Machine, values: &[u64; 6], live: RegSet) -> Machine {
        let mut stack = vec![0; 0x1000];
        stack[0x800..0x808].copy_from_slice(&RETURN_VA.to_le_bytes());
        machine.map_memory(STACK_BASE, stack, true).unwrap();
        machine.set_register(Gpr::Rsp, STACK_TOP);
        for (gpr, &value) in INPUTS.into_iter().zip(values) {
            if live.contains_gpr(gpr) {
                machine.set_register(gpr, value);
            }
        }
        machine
    }

    fn observable(function: &Function, machine: Machine) -> Result<Vec<u64>, EvalError> {
        let execution = machine.run(function, 10_000)?;
        Ok(RegSet::WIN64_RETURN
            .gprs()
            .map(|gpr| execution.machine.register(gpr))
            .collect())
    }

    /// Removing every reported write and pair keeps the Win64-visible result,
    /// and a strict run with only the entry live-in registers initialized
    /// never reads an uninitialized register.
    #[test]
    fn removing_reported_junk_preserves_evaluated_results() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let (mut compared, mut with_dead, mut with_pairs) = (0, 0, 0);
        for case in 0..512 {
            let bytes = program(&mut rng);
            let function = lift(&bytes);
            assert!(
                !function
                    .instructions
                    .iter()
                    .any(|instruction| matches!(instruction.operation, Operation::Unknown { .. })),
                "case {case}: {bytes:02x?}"
            );
            let layout = Layout::new(&function, NEVER).unwrap();
            let liveness = Liveness::compute(&layout, NEVER).unwrap();
            let report = find_junk(&function, &liveness, NEVER).unwrap();
            with_dead += usize::from(!report.dead_writes.is_empty());
            with_pairs += usize::from(!report.push_pop_pairs.is_empty());
            let mut edited = function.clone();
            let removed = report.dead_writes.iter().map(|dead| dead.source.va).chain(
                report
                    .push_pop_pairs
                    .iter()
                    .flat_map(|pair| [pair.push.va, pair.pop.va]),
            );
            for va in removed {
                let index = layout.index(va).unwrap();
                edited.instructions[index].operation = Operation::Nop;
            }
            let entry_live = liveness.live_in(0);
            assert!(!entry_live.has_flags(), "case {case}: {bytes:02x?}");
            for _ in 0..4 {
                let values: [u64; 6] = std::array::from_fn(|_| rng.next());
                let strict = machine(Machine::strict(), &values, entry_live).run(&function, 10_000);
                assert!(
                    !matches!(strict, Err(EvalError::UninitializedRegister(_))),
                    "case {case}: {bytes:02x?} {:?}",
                    strict.err()
                );
                let Ok(expected) =
                    observable(&function, machine(Machine::default(), &values, RegSet::ALL))
                else {
                    continue;
                };
                let actual = observable(&edited, machine(Machine::default(), &values, RegSet::ALL));
                assert_eq!(
                    actual.ok(),
                    Some(expected),
                    "case {case}: {bytes:02x?} {report:?}"
                );
                compared += 1;
            }
        }
        eprintln!("compared {compared}, with dead writes {with_dead}, with pairs {with_pairs}");
        // The seed is fixed; these floors keep the generator from silently
        // degenerating (observed: 1809 compared runs, 505 and 265 programs).
        assert!(compared >= 1536, "{compared}");
        assert!(with_dead >= 384, "{with_dead}");
        assert!(with_pairs >= 128, "{with_pairs}");
    }
}
