//! Field evidence for a single incoming pointer, normalized to its entry value.

use super::{ARG_REGS, AccessKind, VOLATILE_REGS, WIN64_HOME_BYTES, argument_ranges::Ranges};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::*;
use std::collections::BTreeMap;

const MAX_LAYOUT_BYTES: u32 = 4096;
const MAX_TRACKED_SPILLS: usize = 8;
const MAX_POINTER_LOADS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgumentLayout {
    pub position: u8,
    /// End of the last observed access. The object's total size is unknown.
    pub minimum_size: u32,
    pub regions: Vec<Region>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerLayout {
    pub position: u8,
    pub path: Vec<PointerLoad>,
    pub minimum_size: u32,
    pub regions: Vec<Region>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerLoad {
    pub offset: u32,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackLayout {
    /// Offset of the object base from RSP at function entry.
    pub entry_offset: i64,
    pub base: Source,
    pub minimum_size: u32,
    pub regions: Vec<Region>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    pub offset: u32,
    pub size: u32,
    #[serde(flatten)]
    pub evidence: RegionEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RegionEvidence {
    Field {
        width: Width,
        accesses: Vec<FieldAccess>,
    },
    Unobserved,
    Overlap {
        accesses: Vec<FieldAccess>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAccess {
    pub source: Source,
    pub address: Address,
    pub offset: u32,
    pub width: Width,
    pub kind: AccessKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArgumentAccess {
    pub(crate) position: u8,
    pub(crate) field: FieldAccess,
    /// The operand uses a pointer loaded from the argument's object graph.
    pub(crate) indirect: bool,
}

/// An argument-based access whose effective operand is known independently of
/// its object-relative offset.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArgumentMemoryAccess {
    pub(crate) source: Source,
    pub(crate) address: Address,
    offset: Option<u32>,
    /// Entry argument for a direct cursor without a fixed object offset.
    pub(crate) cursor_argument: Option<u8>,
    pub(crate) width: Width,
    pub(crate) kind: AccessKind,
}

impl From<FieldAccess> for ArgumentMemoryAccess {
    fn from(field: FieldAccess) -> Self {
        Self {
            source: field.source,
            address: field.address,
            offset: Some(field.offset),
            cursor_argument: None,
            width: field.width,
            kind: field.kind,
        }
    }
}

impl ArgumentMemoryAccess {
    pub(crate) fn cursor(
        source: Source,
        address: Address,
        width: Width,
        kind: AccessKind,
        cursor_argument: Option<u8>,
    ) -> Self {
        Self {
            source,
            address,
            offset: None,
            cursor_argument,
            width,
            kind,
        }
    }

    pub(crate) fn agrees_with_field(self, field: FieldAccess) -> bool {
        self.source == field.source
            && self.address == field.address
            && self.width == field.width
            && self.kind == field.kind
            && self.offset.is_none_or(|offset| offset == field.offset)
    }
}

/// An observed byte stride from an incoming pointer. No element count is inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedArgument {
    pub position: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointer_path: Vec<PointerLoad>,
    pub offset: u32,
    pub stride: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_width: Option<Width>,
    pub accesses: Vec<IndexedAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAccess {
    #[serde(flatten)]
    pub access: FieldAccess,
    pub index: IndexEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<IndexBound>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEvidence {
    /// The ADD, LEA, or memory instruction that evaluates the index.
    pub source: Source,
    pub register: Gpr,
    pub stride: u8,
}

/// The access is reached with an unsigned index below an entry argument.
/// This relation does not establish the argument object's capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexBound {
    pub argument: u8,
    pub compare: Source,
    pub branch: Source,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Origin {
    object: Object,
    /// A joined direct argument cursor may vary across incoming paths.
    offset: Option<i64>,
    index: Option<IndexEvidence>,
}

impl Origin {
    fn bounded_offset(self, width: Width, limit: u32) -> Option<u32> {
        bounded_offset(self.offset?, width, limit)
    }

    fn join(self, incoming: Self, allow_varying: bool) -> Option<Self> {
        if self == incoming {
            return Some(self);
        }
        (allow_varying
            && self.object == incoming.object
            && matches!(self.object.root, Root::Argument(_))
            && self.object.path.iter().all(Option::is_none)
            && self.index.is_none()
            && incoming.index.is_none())
        .then_some(Self {
            offset: None,
            ..self
        })
    }
}

fn bounded_offset(offset: i64, width: Width, limit: u32) -> Option<u32> {
    let offset = u32::try_from(offset).ok()?;
    (offset <= limit.checked_sub(width.bits() / 8)?).then_some(offset)
}

pub(crate) type IndexResolver<'a> = &'a dyn Fn(IndexEvidence) -> Option<u64>;
pub(crate) type PrivateWriteBounds<'a> = &'a dyn Fn(Source) -> Option<(i64, i64)>;

#[derive(Clone, Copy)]
pub(super) struct IndexProofs<'a> {
    pub(super) constants: Option<IndexResolver<'a>>,
    pub(super) ranges: Option<&'a Ranges>,
    pub(super) private_writes: Option<PrivateWriteBounds<'a>>,
}

fn indexed_offset(
    offset: i64,
    index: IndexEvidence,
    width: Width,
    limit: u32,
    resolve_index: Option<IndexResolver<'_>>,
) -> Option<u32> {
    let index_bits = resolve_index?(index)?;
    let scaled = (index_bits as i64).checked_mul(i64::from(index.stride))?;
    bounded_offset(offset.checked_add(scaled)?, width, limit)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Object {
    root: Root,
    path: [Option<(u64, u32)>; MAX_POINTER_LOADS],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Root {
    Argument(u8),
    Stack { entry_offset: i64, base_va: u64 },
}

impl Object {
    fn load(self, offset: u32, va: u64) -> Option<Self> {
        let mut object = self;
        *object.path.iter_mut().find(|step| step.is_none())? = Some((va, offset));
        Some(object)
    }

    fn sources(self, source_at: impl Fn(u64) -> Option<Source>) -> Option<Vec<PointerLoad>> {
        self.path
            .into_iter()
            .flatten()
            .map(|(va, offset)| {
                Some(PointerLoad {
                    offset,
                    source: source_at(va)?,
                })
            })
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Spill {
    offset: i64,
    origin: Origin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Origins {
    registers: [Option<Origin>; 16],
    spills: [Option<Spill>; MAX_TRACKED_SPILLS],
    disjoint_argument_writes: Option<u32>,
    allow_varying: bool,
}

impl Origins {
    fn argument(position: u8) -> Origin {
        Origin {
            object: Object {
                root: Root::Argument(position),
                path: [None; MAX_POINTER_LOADS],
            },
            offset: Some(0),
            index: None,
        }
    }

    pub(super) fn from_receiver_cast(
        position: u8,
        location: super::nullable_receiver::Storage,
        rsp: Option<i64>,
    ) -> Self {
        // Start at the proved cast value. Forget other origins so the
        // unadjusted argument cannot stand in for the adjusted receiver.
        let mut origins = Self {
            registers: [None; 16],
            spills: [None; MAX_TRACKED_SPILLS],
            disjoint_argument_writes: None,
            allow_varying: false,
        };
        let origin = Some(Self::argument(position));
        match location {
            super::nullable_receiver::Storage::Register(register) => {
                origins.write(register, origin)
            }
            super::nullable_receiver::Storage::Stack(offset) => {
                origins.store(Some(offset), Width::W64, rsp, origin);
            }
        }
        origins
    }

    pub(super) fn entry() -> Self {
        let mut registers = [None; 16];
        for (index, register) in ARG_REGS.into_iter().enumerate() {
            registers[register as usize] = Some(Self::argument(index as u8 + 1));
        }
        Self {
            registers,
            spills: [None; MAX_TRACKED_SPILLS],
            disjoint_argument_writes: None,
            allow_varying: false,
        }
    }

    pub(super) fn assume_disjoint_argument_writes(&mut self, maximum_object_bytes: Option<u32>) {
        self.disjoint_argument_writes = Some(maximum_object_bytes.unwrap_or(MAX_LAYOUT_BYTES));
    }

    pub(super) fn allow_varying_offsets(&mut self) {
        self.allow_varying = true;
    }

    pub(super) fn join(&mut self, other: Self) {
        let allow_varying = self.allow_varying;
        for (current, incoming) in self.registers.iter_mut().zip(other.registers) {
            *current = current
                .zip(incoming)
                .and_then(|(a, b)| a.join(b, allow_varying));
        }
        for spill in &mut self.spills {
            *spill = spill.and_then(|current| {
                let incoming = other
                    .spills
                    .iter()
                    .flatten()
                    .find(|entry| entry.offset == current.offset)?;
                Some(Spill {
                    origin: current.origin.join(incoming.origin, allow_varying)?,
                    ..current
                })
            });
        }
    }

    fn address(self, address: Address, source: Source) -> Option<Origin> {
        if address.width != AddressWidth::W64 {
            return None;
        }
        let mut origin = self.registers[address.base? as usize]?;
        if let Some(offset) = origin.offset {
            origin.offset = Some(offset.checked_add(address.displacement as i64)?);
        }
        if let Some(register) = address.index {
            if origin.offset.is_none()
                || origin.index.is_some()
                || !matches!(address.scale, 1 | 2 | 4 | 8)
            {
                return None;
            }
            origin.index = Some(IndexEvidence {
                source,
                register,
                stride: address.scale,
            });
        }
        Some(origin)
    }

    pub(super) fn direct_argument_address(
        self,
        address: Address,
        source: Source,
    ) -> Option<(u8, u32)> {
        let (position, offset, index) = self.direct_argument_origin(address, source)?;
        index
            .is_none()
            .then_some((position, u32::try_from(offset).ok()?))
    }

    pub(super) fn direct_argument_origin(
        self,
        address: Address,
        source: Source,
    ) -> Option<(u8, i64, Option<IndexEvidence>)> {
        let origin = self.address(address, source)?;
        let Root::Argument(position) = origin.object.root else {
            return None;
        };
        if origin.object.path.iter().any(Option::is_some) {
            return None;
        }
        Some((position, origin.offset?, origin.index))
    }

    pub(super) fn argument_pointer_loads(
        self,
        register: Gpr,
    ) -> Option<(u8, impl Iterator<Item = (u64, u32)>)> {
        let origin = self.registers[register as usize]?;
        let Root::Argument(position) = origin.object.root else {
            return None;
        };
        if origin.offset != Some(0) || origin.index.is_some() {
            return None;
        }
        Some((position, origin.object.path.into_iter().flatten()))
    }

    fn value(
        self,
        value: Value,
        source: Source,
        stack: impl Fn(Address) -> Option<i64>,
    ) -> Option<Origin> {
        match value {
            Value::Read {
                location: Location::Register { register },
            } if register.part == RegisterPart::Full64 => self.registers[register.parent as usize],
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W64,
                    },
            } => {
                if let Some(offset) = stack(address).or_else(|| self.local_address(address, source))
                {
                    return self
                        .spills
                        .iter()
                        .flatten()
                        .find(|entry| entry.offset == offset)
                        .map(|entry| entry.origin);
                }
                let origin = self.address(address, source)?;
                if origin.index.is_some() || !matches!(origin.object.root, Root::Argument(_)) {
                    return None;
                }
                let offset = origin.bounded_offset(Width::W64, MAX_LAYOUT_BYTES)?;
                Some(Origin {
                    object: origin.object.load(offset, source.va)?,
                    offset: Some(0),
                    index: None,
                })
            }
            _ => None,
        }
    }

    pub(super) fn entry_argument(
        self,
        operand: Value,
        source: Source,
        stack: impl Fn(Address) -> Option<i64>,
    ) -> Option<u8> {
        let origin = self.value(operand, source, stack)?;
        let Root::Argument(position) = origin.object.root else {
            return None;
        };
        (origin.offset == Some(0)
            && origin.index.is_none()
            && origin.object.path.iter().all(Option::is_none))
        .then_some(position)
    }

    fn local_address(self, address: Address, source: Source) -> Option<i64> {
        let origin = self.address(address, source)?;
        let Root::Stack { entry_offset, .. } = origin.object.root else {
            return None;
        };
        if origin.index.is_some() {
            return None;
        }
        entry_offset.checked_add(origin.offset?)
    }

    fn write(&mut self, register: Register, origin: Option<Origin>) {
        self.registers[register.parent as usize] = if register.part == RegisterPart::Full64 {
            origin
        } else {
            None
        };
    }

    fn store(
        &mut self,
        offset: Option<i64>,
        width: Width,
        rsp: Option<i64>,
        origin: Option<Origin>,
    ) {
        let Some((start, end)) = self.clobber_spills(offset, i64::from(width.bits() / 8)) else {
            return;
        };
        let is_local = end <= 0 && rsp.is_some_and(|rsp| rsp <= start);
        let is_home = start >= 8 && end <= 40;
        if width == Width::W64
            && (is_local || is_home)
            && let Some(origin) = origin
            && let Some(slot) = self.spills.iter_mut().find(|entry| entry.is_none())
        {
            *slot = Some(Spill {
                offset: start,
                origin,
            });
        }
    }

    fn clobber_spills(&mut self, offset: Option<i64>, bytes: i64) -> Option<(i64, i64)> {
        let Some((start, end)) =
            offset.and_then(|start| start.checked_add(bytes).map(|end| (start, end)))
        else {
            self.spills.fill(None);
            return None;
        };
        for spill in &mut self.spills {
            if spill.is_some_and(|entry| start < entry.offset + 8 && entry.offset < end) {
                *spill = None;
            }
        }
        Some((start, end))
    }

    pub(super) fn after(
        mut self,
        operation: &Operation,
        source_location: Source,
        stack: impl Fn(Address) -> Option<i64> + Copy,
        rsp: Option<i64>,
        index_proofs: Option<IndexProofs<'_>>,
        preserve_argument_spills: bool,
    ) -> Self {
        let write_bounds = index_proofs
            .and_then(|proofs| proofs.private_writes)
            .and_then(|bounds| bounds(source_location));
        let private_write = write_bounds.and_then(|(start, end)| {
            let bytes = end.checked_sub(start)?;
            (rsp.is_some_and(|rsp| rsp <= start) && end <= 0 && bytes > 0).then_some((start, bytes))
        });
        if let Some((start, bytes)) = private_write
            && !matches!(operation, Operation::Call { .. })
            && liveness::effects(operation).writes_memory
        {
            // This is a write union, so it can kill a spill but cannot
            // establish a reaching pointer store.
            self.clobber_spills(Some(start), bytes);
            for register in flow::written_registers(operation).into_iter().flatten() {
                self.write(register, None);
            }
            return self;
        }
        if let Some(limit) = self.disjoint_argument_writes
            && let Operation::Move {
                destination: Location::Memory { address, width },
                ..
            }
            | Operation::Update {
                destination: Location::Memory { address, width },
                ..
            }
            | Operation::SetCondition {
                destination: Location::Memory { address, width },
                ..
            } = *operation
            && stack(address).is_none()
            && self
                .address(address, source_location)
                .is_some_and(|origin| {
                    // Access admission also bounds the base offset before adding the index.
                    let Root::Argument(position) = origin.object.root else {
                        return false;
                    };
                    origin.object.path.iter().all(Option::is_none)
                        && match (origin.offset, origin.index) {
                            (Some(offset), Some(index)) => index_proofs.is_some_and(|proofs| {
                                indexed_offset(offset, index, width, limit, proofs.constants)
                                    .is_some()
                                    || proofs.ranges.is_some_and(|ranges| {
                                        // The C caller checks all operands before relying
                                        // on A1 to preserve spills across these stores.
                                        ranges.contains(index, width, offset, position)
                                    })
                            }),
                            (Some(_), None) => origin.bounded_offset(width, limit).is_some(),
                            // In the guarded leaf, A1 keeps argument-derived
                            // accesses outside the activation, regardless of
                            // the cursor's loop-varying displacement.
                            (None, None) => self.allow_varying,
                            (None, Some(_)) => false,
                        }
                })
        {
            return self;
        }
        match *operation {
            Operation::StoreXmm { address, .. } => {
                self.clobber_spills(
                    stack(address).or_else(|| self.local_address(address, source_location)),
                    16,
                );
            }
            Operation::StoreVector { address, width, .. } => {
                self.clobber_spills(
                    stack(address).or_else(|| self.local_address(address, source_location)),
                    i64::from(width.bytes()),
                );
            }
            Operation::NarrowF16 {
                destination: PackedLocation::Memory { address },
                width,
                ..
            } => {
                self.clobber_spills(
                    stack(address).or_else(|| self.local_address(address, source_location)),
                    i64::from(width.bytes() / 2),
                );
            }
            Operation::StoreMxcsr { address } => self.store(
                stack(address).or_else(|| self.local_address(address, source_location)),
                Width::W32,
                rsp,
                None,
            ),
            Operation::SetCondition { destination, .. }
            | Operation::XmmToBits { destination, .. } => match destination {
                Location::Register { register } => self.write(register, None),
                Location::Memory { address, width } => self.store(
                    stack(address).or_else(|| self.local_address(address, source_location)),
                    width,
                    rsp,
                    None,
                ),
            },
            Operation::MoveMask {
                destination, width, ..
            } => match destination {
                MaskLocation::Gpr { register } => self.write(register, None),
                MaskLocation::Memory { address } => self.store(
                    stack(address).or_else(|| self.local_address(address, source_location)),
                    width,
                    rsp,
                    None,
                ),
                MaskLocation::Register { .. } => {}
            },
            Operation::ScalarToSigned { destination, .. }
            | Operation::ScalarToUnsigned { destination, .. }
            | Operation::HalfToInteger { destination, .. } => self.write(destination, None),
            Operation::ScalarMove {
                destination: ScalarLocation::Memory { address },
                width,
                ..
            } => self.store(
                stack(address).or_else(|| self.local_address(address, source_location)),
                width.width(),
                rsp,
                None,
            ),
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                let origin = if extend == Extend::None {
                    self.value(source, source_location, stack)
                } else {
                    None
                };
                match destination {
                    Location::Register { register } => self.write(register, origin),
                    Location::Memory { address, width } => self.store(
                        stack(address).or_else(|| self.local_address(address, source_location)),
                        width,
                        rsp,
                        origin,
                    ),
                }
            }
            Operation::FlaglessRotateRight {
                destination,
                source: operand,
                count: 0,
            } => {
                self.write(
                    destination,
                    self.value(Value::Read { location: operand }, source_location, stack),
                );
            }
            Operation::Address {
                destination,
                address,
            } => {
                let origin = self.address(address, source_location).or_else(|| {
                    let offset = stack(address)?;
                    if matches!(destination.parent, Gpr::Rsp | Gpr::Rbp)
                        || offset >= 0
                        || rsp? > offset
                    {
                        return None;
                    }
                    Some(Origin {
                        object: Object {
                            root: Root::Stack {
                                entry_offset: offset,
                                base_va: source_location.va,
                            },
                            path: [None; MAX_POINTER_LOADS],
                        },
                        offset: Some(0),
                        index: None,
                    })
                });
                self.write(destination, origin);
            }
            Operation::Update {
                destination: Location::Register { register },
                operator,
                source,
                ..
            } => {
                let origin = self.registers[register.parent as usize].and_then(|mut origin| {
                    if let Value::Read {
                        location: Location::Register { register: index },
                    } = source
                        && operator == Alu::Add
                        && index.part == RegisterPart::Full64
                        && register.part == RegisterPart::Full64
                        && origin.offset.is_some()
                        && index.parent != register.parent
                        && origin.index.is_none()
                        && matches!(origin.object.root, Root::Argument(_))
                        && origin.object.path.iter().all(Option::is_none)
                    {
                        origin.index = Some(IndexEvidence {
                            source: source_location,
                            register: index.parent,
                            stride: 1,
                        });
                        return Some(origin);
                    }
                    let Value::Immediate {
                        width: Width::W64,
                        bits,
                    } = source
                    else {
                        return None;
                    };
                    let adjust = match operator {
                        Alu::Add => i64::checked_add,
                        Alu::Subtract => i64::checked_sub,
                        _ => return None,
                    };
                    if let Some(offset) = origin.offset {
                        origin.offset = Some(adjust(offset, bits as i64)?);
                    }
                    Some(origin)
                });
                self.write(register, origin);
            }
            Operation::Shift {
                destination: Location::Register { register },
                ..
            }
            | Operation::DoubleShift {
                destination: Location::Register { register },
                ..
            }
            | Operation::CarryRotate {
                destination: Location::Register { register },
                ..
            }
            | Operation::Multiply {
                destination: register,
                ..
            }
            | Operation::BitComplement {
                destination: register,
                ..
            }
            | Operation::BitReset {
                destination: register,
                ..
            }
            | Operation::BitSet {
                destination: register,
                ..
            }
            | Operation::BitScanForward {
                destination: register,
                ..
            }
            | Operation::BitScanReverse {
                destination: register,
                ..
            }
            | Operation::FlaglessShift {
                destination: register,
                ..
            }
            | Operation::FlaglessRotateRight {
                destination: register,
                ..
            }
            | Operation::Negate {
                destination: Location::Register { register },
            }
            | Operation::CarryArithmetic {
                destination: Location::Register { register },
                ..
            }
            | Operation::BitNot {
                destination: register,
                ..
            } => self.write(register, None),
            Operation::ConditionalMove { destination, .. } => self.write(destination, None),
            Operation::SignExtendDividend { .. }
            | Operation::WideMultiply { .. }
            | Operation::SignedDivide { .. }
            | Operation::UnsignedDivide { .. } => {
                for register in flow::written_registers(operation).into_iter().flatten() {
                    self.write(register, None);
                }
            }
            Operation::Update {
                destination: Location::Memory { address, width },
                ..
            }
            | Operation::Shift {
                destination: Location::Memory { address, width },
                ..
            }
            | Operation::DoubleShift {
                destination: Location::Memory { address, width },
                ..
            }
            | Operation::CarryRotate {
                destination: Location::Memory { address, width },
                ..
            }
            | Operation::Negate {
                destination: Location::Memory { address, width },
            }
            | Operation::CarryArithmetic {
                destination: Location::Memory { address, width },
                ..
            } => {
                self.store(
                    stack(address).or_else(|| self.local_address(address, source_location)),
                    width,
                    rsp,
                    None,
                );
            }
            Operation::Push { .. } => {
                self.store(
                    rsp.and_then(|rsp| rsp.checked_sub(8)),
                    Width::W64,
                    rsp,
                    None,
                );
                self.registers[Gpr::Rsp as usize] = None;
            }
            Operation::Pop { destination } => {
                self.registers[Gpr::Rsp as usize] = None;
                self.write(destination, None);
            }
            Operation::Call { .. } => {
                for register in VOLATILE_REGS {
                    self.registers[register as usize] = None;
                }
                if preserve_argument_spills
                    && (write_bounds.is_none() || private_write.is_some())
                    && let Some(boundary) = rsp
                        .and_then(|offset| offset.checked_add(WIN64_HOME_BYTES))
                        .filter(|offset| *offset <= 0)
                {
                    // The full-width spill keeps its stored argument address,
                    // including an offset or index evaluated before the call.
                    for slot in &mut self.spills {
                        if slot.is_some_and(|spill| {
                            spill.offset < boundary
                                || !matches!(spill.origin.object.root, Root::Argument(_))
                                || spill.origin.object.path.iter().any(Option::is_some)
                        }) {
                            *slot = None;
                        }
                    }
                    if let Some((start, bytes)) = private_write {
                        self.clobber_spills(Some(start), bytes);
                    }
                } else {
                    self.spills.fill(None);
                }
            }
            Operation::Unknown { .. } => {
                self.registers.fill(None);
                self.spills.fill(None);
            }
            Operation::RepeatByte { .. } => {
                for register in flow::written_registers(operation).into_iter().flatten() {
                    self.write(register, None);
                }
                self.spills.fill(None);
            }
            _ if self.allow_varying => {
                for register in flow::written_registers(operation).into_iter().flatten() {
                    self.write(register, None);
                }
                if crate::ir::liveness::effects(operation).writes_memory {
                    self.spills.fill(None);
                }
            }
            _ => {}
        }
        self
    }

    pub(super) fn keep_live_stack(&mut self, rsp: Option<i64>) {
        let expired = |origin: Origin| matches!(origin.object.root, Root::Stack { entry_offset, .. } if rsp.is_none_or(|rsp| entry_offset < rsp));
        for origin in &mut self.registers {
            if origin.is_some_and(expired) {
                *origin = None;
            }
        }
        for spill in &mut self.spills {
            if spill.is_some_and(|entry| {
                rsp.is_none_or(|rsp| entry.offset < rsp) || expired(entry.origin)
            }) {
                *spill = None;
            }
        }
    }
}

type FieldGroups = BTreeMap<(u32, u32), Vec<FieldAccess>>;

struct EndIndexedAccess {
    access: ArgumentMemoryAccess,
    index: IndexEvidence,
    offset: i64,
    position: u8,
}

#[derive(Default)]
pub(super) struct Observations {
    pub(super) allow_large_pointee_offsets: bool,
    fixed: BTreeMap<Object, FieldGroups>,
    indexed: BTreeMap<(Object, u32, u8), Vec<IndexedAccess>>,
    end_indexed: Vec<EndIndexedAccess>,
    cursors: Vec<ArgumentMemoryAccess>,
}

#[derive(Default)]
pub(super) struct Layouts {
    pub arguments: Vec<ArgumentLayout>,
    pub pointers: Vec<PointerLayout>,
    pub indexed: Vec<IndexedArgument>,
    pub stack: Vec<StackLayout>,
}

impl Observations {
    fn take_cursors(&mut self, ranges: &Ranges) -> Vec<ArgumentMemoryAccess> {
        let mut accesses = std::mem::take(&mut self.cursors);
        accesses.extend(
            std::mem::take(&mut self.end_indexed)
                .into_iter()
                .filter_map(
                    |EndIndexedAccess {
                         access,
                         index,
                         offset,
                         position,
                     }| {
                        ranges
                            .contains(index, access.width, offset, position)
                            .then_some(access)
                    },
                ),
        );
        accesses
    }

    pub(super) fn argument_accesses(
        mut self,
        maximum_object_bytes: Option<u32>,
        resolve_index: Option<IndexResolver<'_>>,
        prove_bound: impl Fn(IndexEvidence) -> Option<IndexBound>,
        ranges: &Ranges,
        include_indirect_reads: bool,
        cancel: Cancellation<'_>,
    ) -> Result<(Vec<ArgumentAccess>, Vec<ArgumentMemoryAccess>), Cancelled> {
        let mut accesses = Vec::new();
        let mut cursors = self.take_cursors(ranges);
        for (object, fields) in self.fixed {
            cancel.check()?;
            let Root::Argument(position) = object.root else {
                continue;
            };
            let indirect = object.path.iter().any(Option::is_some);
            if !indirect || include_indirect_reads {
                accesses.extend(fields.into_values().flatten().filter_map(|field| {
                    (!indirect || field.kind == AccessKind::Read).then_some(ArgumentAccess {
                        position,
                        field,
                        indirect,
                    })
                }));
            }
        }
        if resolve_index.is_some() {
            let limit = maximum_object_bytes.unwrap_or(MAX_LAYOUT_BYTES);
            for ((object, _, _), indexed) in self.indexed {
                let Root::Argument(position) = object.root else {
                    continue;
                };
                if object.path.iter().any(Option::is_some) {
                    continue;
                }
                for IndexedAccess {
                    mut access, index, ..
                } in indexed
                {
                    cancel.check()?;
                    if let Some(offset) = indexed_offset(
                        i64::from(access.offset),
                        index,
                        access.width,
                        limit,
                        resolve_index,
                    ) {
                        access.offset = offset;
                        accesses.push(ArgumentAccess {
                            position,
                            field: access,
                            indirect: false,
                        });
                    } else if (access.kind == AccessKind::Read
                        && access.offset == 0
                        && access.width == Width::W8
                        && index.stride == 1
                        && prove_bound(index).is_some_and(|bound| bound.argument != position))
                        || (access.kind != AccessKind::Address
                            && ranges.contains(
                                index,
                                access.width,
                                i64::from(access.offset),
                                position,
                            ))
                    {
                        // This check bounds the evaluated operand. It does
                        // not determine a finite field offset for a caller.
                        cursors.push(ArgumentMemoryAccess::cursor(
                            access.source,
                            access.address,
                            access.width,
                            access.kind,
                            Some(position),
                        ));
                    }
                }
            }
        }
        Ok((accesses, cursors))
    }

    pub(super) fn record(
        &mut self,
        origins: Origins,
        source: Source,
        address: Address,
        width: Width,
        kind: AccessKind,
        rsp: Option<i64>,
    ) {
        let Some(origin) = origins.address(address, source) else {
            return;
        };
        if origins.allow_varying
            && kind != AccessKind::Address
            && width == Width::W8
            && let Root::Argument(position) = origin.object.root
            && origin.object.path.iter().all(Option::is_none)
            && let (Some(offset), Some(index)) = (origin.offset, origin.index)
            && offset < 0
            && index.stride == 1
        {
            // The negative displacement is a bias, not a field offset.
            let access = ArgumentMemoryAccess::cursor(source, address, width, kind, Some(position));
            if self
                .end_indexed
                .last()
                .is_none_or(|last| last.access != access)
            {
                self.end_indexed.push(EndIndexedAccess {
                    access,
                    index,
                    offset,
                    position,
                });
            }
            return;
        }
        if origin.offset.is_none() {
            if kind != AccessKind::Address {
                let cursor_argument = match origin.object.root {
                    Root::Argument(position)
                        if origin.index.is_none()
                            && origin.object.path.iter().all(Option::is_none) =>
                    {
                        Some(position)
                    }
                    _ => None,
                };
                let access =
                    ArgumentMemoryAccess::cursor(source, address, width, kind, cursor_argument);
                if self.cursors.last() != Some(&access) {
                    self.cursors.push(access);
                }
            }
            return;
        }
        let limit = match origin.object.root {
            Root::Argument(_) if origin.object.path.iter().all(Option::is_none) => {
                origins.disjoint_argument_writes.unwrap_or(MAX_LAYOUT_BYTES)
            }
            Root::Argument(_)
                if self.allow_large_pointee_offsets
                    && kind == AccessKind::Read
                    && origin.index.is_none() =>
            {
                // The C proof keeps the original address. It records this
                // operand's offset, without allocating or sizing the pointee.
                u32::MAX
            }
            _ => MAX_LAYOUT_BYTES,
        };
        let Some(offset) = origin.bounded_offset(width, limit) else {
            return;
        };
        let size = width.bits() / 8;
        if let Root::Stack { entry_offset, .. } = origin.object.root {
            let Some(start) = entry_offset.checked_add(i64::from(offset)) else {
                return;
            };
            if origin.index.is_some()
                || rsp.is_none_or(|rsp| rsp > entry_offset)
                || start.checked_add(i64::from(size)).is_none_or(|end| end > 0)
            {
                return;
            }
        }
        let access = FieldAccess {
            source,
            address,
            offset,
            width,
            kind,
        };
        if let Some(index) = origin.index {
            let accesses = self
                .indexed
                .entry((origin.object, offset, index.stride))
                .or_default();
            let evidence = IndexedAccess {
                access,
                index,
                bound: None,
            };
            if accesses.last() != Some(&evidence) {
                accesses.push(evidence);
            }
            return;
        }
        let accesses = self
            .fixed
            .entry(origin.object)
            .or_default()
            .entry((offset, size))
            .or_default();
        if !accesses
            .iter()
            .rev()
            .take_while(|prior| prior.source == source)
            .any(|prior| *prior == access)
        {
            accesses.push(access);
        }
    }

    pub(super) fn layouts(
        self,
        source_at: impl Fn(u64) -> Option<Source> + Copy,
        reserved_stack: Option<&BTreeMap<i64, i64>>,
    ) -> Layouts {
        let mut layouts = Layouts::default();
        let mut indexed = self.indexed.into_iter().peekable();
        let mut previous = None;
        while let Some(((object, offset, stride), accesses)) = indexed.next() {
            let Root::Argument(position) = object.root else {
                continue;
            };
            let base = (object, offset);
            let mixed_stride = previous == Some(base)
                || indexed
                    .peek()
                    .is_some_and(|((object, offset, _), _)| (*object, *offset) == base);
            previous = Some(base);
            let bytes = u32::from(stride);
            let width = accesses[0].access.width;
            let conflicting_fixed = self.fixed.get(&object).is_some_and(|fields| {
                fields
                    .range((offset.saturating_sub(7), 0)..=(offset + bytes - 1, u32::MAX))
                    .any(|(&(start, size), _)| {
                        start + size > offset && (start != offset || size != bytes)
                    })
            });
            let element_width = (!mixed_stride
                && !conflicting_fixed
                && width.bits() / 8 == bytes
                && accesses.iter().all(|entry| entry.access.width == width))
            .then_some(width);
            let Some(pointer_path) = object.sources(source_at) else {
                continue;
            };
            layouts.indexed.push(IndexedArgument {
                position,
                pointer_path,
                offset,
                stride,
                element_width,
                accesses,
            });
        }
        for (object, fields) in self.fixed {
            let Some((&(first, _), _)) = fields.first_key_value() else {
                continue;
            };
            let Some((&(last, _), _)) = fields.last_key_value() else {
                continue;
            };
            if let Root::Stack {
                entry_offset,
                base_va,
            } = object.root
            {
                let (Some(reserved), Some(base)) = (reserved_stack, source_at(base_va)) else {
                    continue;
                };
                if first != 0 || last == 0 {
                    continue;
                }
                let (minimum_size, regions) = layout_regions(fields);
                let end = entry_offset + i64::from(minimum_size);
                if reserved
                    .range(entry_offset.saturating_sub(WIN64_HOME_BYTES - 1)..end)
                    .any(|(_, &stop)| stop > entry_offset)
                {
                    continue;
                }
                layouts.stack.push(StackLayout {
                    entry_offset,
                    base,
                    minimum_size,
                    regions,
                });
                continue;
            }
            let Root::Argument(position) = object.root else {
                unreachable!()
            };
            let Some(path) = object.sources(source_at) else {
                continue;
            };
            if path.is_empty() && first == last {
                continue;
            }
            let (minimum_size, regions) = layout_regions(fields);
            if path.is_empty() {
                layouts.arguments.push(ArgumentLayout {
                    position,
                    minimum_size,
                    regions,
                });
            } else {
                layouts.pointers.push(PointerLayout {
                    position,
                    path,
                    minimum_size,
                    regions,
                });
            }
        }
        layouts
    }
}

fn layout_regions(fields: FieldGroups) -> (u32, Vec<Region>) {
    let mut regions = Vec::new();
    let mut end = 0;
    let mut fields = fields.into_iter().peekable();
    while let Some(((offset, size), mut accesses)) = fields.next() {
        if end < offset {
            regions.push(Region {
                offset: end,
                size: offset - end,
                evidence: RegionEvidence::Unobserved,
            });
        }
        end = offset + size;
        let width = accesses[0].width;
        let mut overlap = false;
        while fields.peek().is_some_and(|((start, _), _)| *start < end) {
            let ((start, size), next) = fields.next().expect("the overlapping region was peeked");
            end = end.max(start + size);
            accesses.extend(next);
            overlap = true;
        }
        let evidence = if overlap {
            RegionEvidence::Overlap { accesses }
        } else {
            RegionEvidence::Field { width, accesses }
        };
        regions.push(Region {
            offset,
            size: end - offset,
            evidence,
        });
    }
    (end, regions)
}
