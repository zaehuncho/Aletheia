//! Reconstruct vector effects with explicit XMM and YMM lanes.

use super::{
    ARGUMENT_REGISTERS, Builder, StackEvidence, calls::Calls, predicates::CapturedFlag,
    scalar_parameter, valid_address,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::FunctionAst;
use crate::ir::calls::{ValueOrigin, value_origin};
use crate::ir::flow::{Definition, Layout, Ssa, full_register_origin};
use crate::ir::frame::{UnwindReport, fixed_rsp_adjustment};
use crate::ir::liveness::{self, RegSet};
use crate::ir::{
    Address, AddressWidth, EmbeddedRounding, F16Rounding, FloatEstimate, FloatPredicate,
    FloatToUnsignedRounding, FmaOperator, FmaOrder, Gpr, Location, Operation, PackedConversion,
    PackedDwordOperator, PackedLocation, Register, RegisterPart, ScalarCompareMode, ScalarLocation,
    ScalarOperator, ScalarWidth, Value, VectorWidth, Width, Xmm,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const TRACKED: usize = 16;
const LOW_HALF: u32 = u16::MAX as u32;
const NONVOLATILE: u16 = u16::MAX << (Xmm::Xmm6 as usize);
type Known = [u32; TRACKED];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Flow {
    known: Known,
    original: u16,
    saved: u16,
}

impl Flow {
    const ENTRY: Self = Self {
        known: [0; TRACKED],
        original: NONVOLATILE,
        saved: 0,
    };

    fn meet(self, other: Self) -> Self {
        Self {
            known: std::array::from_fn(|reg| self.known[reg] & other.known[reg]),
            original: self.original & other.original,
            saved: self.saved & other.saved,
        }
    }
}

#[derive(Clone, Copy)]
struct Memory {
    address: Address,
    width: VectorWidth,
    aligned: bool,
}

#[derive(Clone, Copy)]
enum FloatForm {
    Packed {
        width: VectorWidth,
        left: Option<Xmm>,
    },
    Scalar {
        merge: Xmm,
    },
}

impl FloatForm {
    fn merge(self) -> Option<Xmm> {
        match self {
            Self::Packed { left, .. } => left,
            Self::Scalar { merge } => Some(merge),
        }
    }
}

#[derive(Clone, Copy)]
enum FloatOperation {
    Arithmetic {
        operator: ScalarOperator,
        vex: bool,
    },
    Fused {
        operator: FmaOperator,
        order: FmaOrder,
        second: Xmm,
    },
    Sqrt {
        vex: bool,
    },
    ScalarConvert {
        output: ScalarWidth,
        vex: bool,
    },
    Mask {
        predicate: FloatPredicate,
        vex: bool,
    },
    Estimate {
        operation: FloatEstimate,
        vex: bool,
    },
}

impl FloatOperation {
    fn vex(self) -> bool {
        match self {
            Self::Mask { vex, .. }
            | Self::Estimate { vex, .. }
            | Self::Arithmetic { vex, .. }
            | Self::Sqrt { vex }
            | Self::ScalarConvert { vex, .. } => vex,
            Self::Fused { .. } => true,
        }
    }

    fn reads_merge(self) -> bool {
        matches!(
            self,
            Self::Arithmetic { .. } | Self::Fused { .. } | Self::Mask { .. }
        )
    }

    fn second(self, form: FloatForm) -> Option<Xmm> {
        match self {
            Self::Fused { second, .. } => Some(second),
            _ => form.merge(),
        }
    }
}

#[derive(Clone, Copy)]
enum ConversionInput {
    Quadword,
    Vector(VectorWidth),
}

#[derive(Clone, Copy)]
enum ConversionOpcode {
    Packed(PackedConversion),
    WidenF16,
}

#[derive(Clone, Copy)]
struct Conversion {
    opcode: ConversionOpcode,
    input: ConversionInput,
    output: VectorWidth,
    vex: bool,
}

impl Conversion {
    fn new(kind: PackedConversion, lanes: u8, vex: bool) -> Option<Self> {
        let (input_bytes, output_bytes) = kind.byte_widths(lanes, vex)?;
        let input = match input_bytes {
            8 => ConversionInput::Quadword,
            16 => ConversionInput::Vector(VectorWidth::W128),
            32 => ConversionInput::Vector(VectorWidth::W256),
            _ => return None,
        };
        let output = if output_bytes == 32 {
            VectorWidth::W256
        } else {
            VectorWidth::W128
        };
        Some(Self {
            opcode: ConversionOpcode::Packed(kind),
            input,
            output,
            vex,
        })
    }

    fn widen_f16(output: VectorWidth) -> Self {
        let input = match output {
            VectorWidth::W128 => ConversionInput::Quadword,
            VectorWidth::W256 => ConversionInput::Vector(VectorWidth::W128),
        };
        Self {
            opcode: ConversionOpcode::WidenF16,
            input,
            output,
            vex: true,
        }
    }

    fn hook(self) -> String {
        let ConversionOpcode::Packed(kind) = self.opcode else {
            return format!("aletheia_vcvtph2ps{}", vector_bits(self.output));
        };
        let instruction = match kind {
            PackedConversion::DqToPs => "cvtdq2ps",
            PackedConversion::DqToPd => "cvtdq2pd",
            PackedConversion::PsToPd => "cvtps2pd",
            PackedConversion::PdToPs => "cvtpd2ps",
            PackedConversion::PsToDq => "cvtps2dq",
            PackedConversion::TruncatePsToDq => "cvttps2dq",
            PackedConversion::PdToDq => "cvtpd2dq",
            PackedConversion::TruncatePdToDq => "cvttpd2dq",
        };
        if self.vex {
            let encoding = if self.output == VectorWidth::W256
                || matches!(self.input, ConversionInput::Vector(VectorWidth::W256))
            {
                256
            } else {
                128
            };
            format!("aletheia_v{instruction}{encoding}")
        } else {
            format!("aletheia_{instruction}")
        }
    }
}

#[derive(Clone, Copy)]
enum Effect {
    Load {
        destination: Xmm,
        memory: Memory,
        vex: bool,
    },
    Store {
        source: Xmm,
        memory: Memory,
    },
    Copy {
        destination: Xmm,
        source: Xmm,
        width: VectorWidth,
        vex: bool,
    },
    Dword {
        destination: Xmm,
        source: PackedLocation,
        operator: PackedDwordOperator,
    },
    ScalarLoad {
        destination: Xmm,
        address: Address,
        width: ScalarWidth,
        vex: bool,
    },
    ScalarStore {
        source: Xmm,
        address: Address,
        width: ScalarWidth,
    },
    ScalarMerge {
        destination: Xmm,
        merge: Xmm,
        source: Xmm,
        width: ScalarWidth,
        vex: bool,
    },
    Float {
        destination: Xmm,
        source: PackedLocation,
        form: FloatForm,
        operator: FloatOperation,
        element: ScalarWidth,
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
        rounding: Option<EmbeddedRounding>,
    },
    ScalarToUnsigned {
        destination: Register,
        source: ScalarLocation,
        width: ScalarWidth,
        rounding: FloatToUnsignedRounding,
    },
    ScalarCompare {
        left: Xmm,
        right: ScalarLocation,
        width: ScalarWidth,
        mode: ScalarCompareMode,
    },
    Convert {
        destination: Xmm,
        source: PackedLocation,
        conversion: Conversion,
    },
    NarrowF16 {
        destination: PackedLocation,
        source: Xmm,
        width: VectorWidth,
        rounding: F16Rounding,
    },
    Mxcsr {
        address: Address,
        store: bool,
    },
    Shift {
        destination: Xmm,
        count: u8,
    },
    Zero {
        destination: Xmm,
        width: VectorWidth,
    },
    ZeroUpper,
    ZeroAll,
    Save(Xmm),
    Restore {
        destination: Xmm,
        vex: bool,
    },
}

impl Effect {
    fn decode(operation: &Operation) -> Option<Self> {
        let w128 = VectorWidth::W128;
        Some(match *operation {
            Operation::LoadXmm {
                destination,
                address,
                aligned,
            } => Self::Load {
                destination,
                memory: Memory {
                    address,
                    width: w128,
                    aligned,
                },
                vex: false,
            },
            Operation::LoadVector {
                destination,
                address,
                width,
                aligned,
            } => Self::Load {
                destination,
                memory: Memory {
                    address,
                    width,
                    aligned,
                },
                vex: true,
            },
            Operation::StoreXmm {
                source,
                address,
                aligned,
            } => Self::Store {
                source,
                memory: Memory {
                    address,
                    width: w128,
                    aligned,
                },
            },
            Operation::StoreVector {
                source,
                address,
                width,
                aligned,
            } => Self::Store {
                source,
                memory: Memory {
                    address,
                    width,
                    aligned,
                },
            },
            Operation::CopyXmm {
                destination,
                source,
            } => Self::Copy {
                destination,
                source,
                width: w128,
                vex: false,
            },
            Operation::CopyVector {
                destination,
                source,
                width,
            } => Self::Copy {
                destination,
                source,
                width,
                vex: true,
            },
            Operation::PackedDword {
                destination,
                source,
                operator,
            } => Self::Dword {
                destination,
                source,
                operator,
            },
            Operation::ScalarMove {
                destination,
                source,
                width,
            } => match (destination, source) {
                (
                    ScalarLocation::Xmm {
                        register: destination,
                    },
                    ScalarLocation::Memory { address },
                ) => Self::ScalarLoad {
                    destination,
                    address,
                    width,
                    vex: false,
                },
                (ScalarLocation::Memory { address }, ScalarLocation::Xmm { register: source }) => {
                    Self::ScalarStore {
                        source,
                        address,
                        width,
                    }
                }
                (
                    ScalarLocation::Xmm {
                        register: destination,
                    },
                    ScalarLocation::Xmm { register: source },
                ) => Self::ScalarMerge {
                    destination,
                    merge: destination,
                    source,
                    width,
                    vex: false,
                },
                _ => return None,
            },
            Operation::LoadAvxScalar {
                destination,
                address,
                width,
            } => Self::ScalarLoad {
                destination,
                address,
                width,
                vex: true,
            },
            Operation::MergeAvxScalar {
                destination,
                merge,
                source,
                width,
            } => Self::ScalarMerge {
                destination,
                merge,
                source,
                width,
                vex: true,
            },
            Operation::ScalarArithmetic {
                destination,
                source,
                width,
                operator,
            } => Self::Float {
                destination,
                source: scalar_location(source),
                form: FloatForm::Scalar { merge: destination },
                operator: FloatOperation::Arithmetic {
                    operator,
                    vex: false,
                },
                element: width,
            },
            Operation::ScalarSqrt {
                destination,
                source,
                width,
            } => Self::Float {
                destination,
                source: scalar_location(source),
                form: FloatForm::Scalar { merge: destination },
                operator: FloatOperation::Sqrt { vex: false },
                element: width,
            },
            Operation::AvxScalarArithmetic {
                destination,
                left,
                source,
                width,
                operator,
            } => Self::Float {
                destination,
                source: scalar_location(source),
                form: FloatForm::Scalar { merge: left },
                operator: FloatOperation::Arithmetic {
                    operator,
                    vex: true,
                },
                element: width,
            },
            Operation::AvxScalarSqrt {
                destination,
                merge,
                source,
                width,
            } => Self::Float {
                destination,
                source: scalar_location(source),
                form: FloatForm::Scalar { merge },
                operator: FloatOperation::Sqrt { vex: true },
                element: width,
            },
            Operation::AvxPackedArithmetic {
                destination,
                left,
                source,
                width,
                element_width,
                operator,
            } => Self::Float {
                destination,
                source,
                form: FloatForm::Packed {
                    width,
                    left: Some(left),
                },
                operator: FloatOperation::Arithmetic {
                    operator,
                    vex: true,
                },
                element: element_width,
            },
            Operation::AvxPackedSqrt {
                destination,
                source,
                width,
                element_width,
            } => Self::Float {
                destination,
                source,
                form: FloatForm::Packed { width, left: None },
                operator: FloatOperation::Sqrt { vex: true },
                element: element_width,
            },
            Operation::FusedMultiplyAdd {
                destination,
                second,
                third,
                order,
                operator,
                element_width,
                vector_width,
            } => {
                let form = match vector_width {
                    Some(width) => FloatForm::Packed {
                        width,
                        left: Some(destination),
                    },
                    None if matches!(
                        operator,
                        FmaOperator::MultiplyAddSubtract | FmaOperator::MultiplySubtractAdd
                    ) =>
                    {
                        return None;
                    }
                    None => FloatForm::Scalar { merge: destination },
                };
                Self::Float {
                    destination,
                    source: third,
                    form,
                    operator: FloatOperation::Fused {
                        operator,
                        order,
                        second,
                    },
                    element: element_width,
                }
            }
            Operation::FloatMaskCompare {
                destination,
                lhs,
                rhs,
                predicate,
                element_width,
                vector_width,
                vex,
            } => {
                if !vex
                    && (lhs != destination
                        || vector_width == Some(VectorWidth::W256)
                        || predicate.immediate() > 7)
                {
                    return None;
                }
                Self::Float {
                    destination,
                    source: rhs,
                    form: match vector_width {
                        Some(width) => FloatForm::Packed {
                            width,
                            left: Some(lhs),
                        },
                        None => FloatForm::Scalar { merge: lhs },
                    },
                    operator: FloatOperation::Mask { predicate, vex },
                    element: element_width,
                }
            }
            Operation::EstimateFloat {
                destination,
                source,
                operation,
                vector_width,
                merge,
                vex,
            } => {
                let form = match (vector_width, merge, vex) {
                    (Some(width), None, true) | (Some(width @ VectorWidth::W128), None, false) => {
                        FloatForm::Packed { width, left: None }
                    }
                    (None, Some(merge), true) => FloatForm::Scalar { merge },
                    (None, None, false) => FloatForm::Scalar { merge: destination },
                    _ => return None,
                };
                Self::Float {
                    destination,
                    source,
                    form,
                    operator: FloatOperation::Estimate { operation, vex },
                    element: ScalarWidth::W32,
                }
            }
            Operation::ConvertScalar {
                destination,
                source,
                from,
                to,
                merge,
            } if from != to => Self::Float {
                destination,
                source: scalar_location(source),
                form: FloatForm::Scalar {
                    merge: merge.unwrap_or(destination),
                },
                operator: FloatOperation::ScalarConvert {
                    output: to,
                    vex: merge.is_some(),
                },
                element: from,
            },
            Operation::SignedToScalar {
                destination,
                source,
                width,
            } if matches!(source.width(), Width::W32 | Width::W64) => Self::SignedToScalar {
                destination,
                source,
                width,
            },
            Operation::ScalarToSigned {
                destination,
                source,
                width,
                truncate,
            } if matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64) => {
                Self::ScalarToSigned {
                    destination,
                    source,
                    width,
                    truncate,
                }
            }
            Operation::UnsignedToScalar {
                destination,
                merge,
                source,
                width,
                rounding,
            } if matches!(source.width(), Width::W32 | Width::W64)
                && (rounding.is_none()
                    || (matches!(source, Location::Register { .. })
                        && (source.width() != Width::W32 || width != ScalarWidth::W64))) =>
            {
                Self::UnsignedToScalar {
                    destination,
                    merge,
                    source,
                    width,
                    rounding,
                }
            }
            Operation::ScalarToUnsigned {
                destination,
                source,
                width,
                rounding,
            } if matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64)
                && (!rounding.suppresses_exceptions()
                    || matches!(source, ScalarLocation::Xmm { .. })) =>
            {
                Self::ScalarToUnsigned {
                    destination,
                    source,
                    width,
                    rounding,
                }
            }
            Operation::ScalarCompare {
                left,
                right,
                width,
                mode,
            } => Self::ScalarCompare {
                left,
                right,
                width,
                mode,
            },
            Operation::PackedConvert {
                destination,
                source,
                conversion,
                lanes,
                vex,
            } => Self::Convert {
                destination,
                source,
                conversion: Conversion::new(conversion, lanes, vex)?,
            },
            Operation::WidenF16 {
                destination,
                source,
                width,
            } => Self::Convert {
                destination,
                source,
                conversion: Conversion::widen_f16(width),
            },
            Operation::NarrowF16 {
                destination,
                source,
                width,
                rounding,
            } => Self::NarrowF16 {
                destination,
                source,
                width,
                rounding,
            },
            Operation::LoadMxcsr { address } => Self::Mxcsr {
                address,
                store: false,
            },
            Operation::StoreMxcsr { address } => Self::Mxcsr {
                address,
                store: true,
            },
            Operation::ShiftXmmBytesRight { destination, count } => {
                Self::Shift { destination, count }
            }
            Operation::ZeroXmm { destination } => Self::Zero {
                destination,
                width: w128,
            },
            Operation::ZeroVector { destination } => Self::Zero {
                destination,
                width: VectorWidth::W256,
            },
            Operation::ZeroVectorUpper => Self::ZeroUpper,
            Operation::ZeroVectors => Self::ZeroAll,
            _ => return None,
        })
    }

    fn memory(self) -> Option<Memory> {
        match self {
            Self::Load { memory, .. } | Self::Store { memory, .. } => Some(memory),
            Self::Dword {
                source: PackedLocation::Memory { address },
                ..
            } => Some(Memory {
                address,
                width: VectorWidth::W128,
                aligned: true,
            }),
            Self::Float {
                source: PackedLocation::Memory { address },
                form: FloatForm::Packed { width, .. },
                operator,
                ..
            } => Some(Memory {
                address,
                width,
                aligned: !operator.vex(),
            }),
            Self::Convert {
                source: PackedLocation::Memory { address },
                conversion:
                    Conversion {
                        input: ConversionInput::Vector(width),
                        vex,
                        ..
                    },
                ..
            } => Some(Memory {
                address,
                width,
                aligned: !vex,
            }),
            _ => None,
        }
    }

    fn memory_address(self) -> Option<Address> {
        match self {
            Self::Mxcsr { address, .. }
            | Self::ScalarLoad { address, .. }
            | Self::ScalarStore { address, .. }
            | Self::Float {
                source: PackedLocation::Memory { address },
                ..
            }
            | Self::Convert {
                source: PackedLocation::Memory { address },
                ..
            }
            | Self::NarrowF16 {
                destination: PackedLocation::Memory { address },
                ..
            }
            | Self::SignedToScalar {
                source: Location::Memory { address, .. },
                ..
            }
            | Self::UnsignedToScalar {
                source: Location::Memory { address, .. },
                ..
            }
            | Self::ScalarToSigned {
                source: ScalarLocation::Memory { address },
                ..
            }
            | Self::ScalarToUnsigned {
                source: ScalarLocation::Memory { address },
                ..
            }
            | Self::ScalarCompare {
                right: ScalarLocation::Memory { address },
                ..
            } => Some(address),
            _ => self.memory().map(|memory| memory.address),
        }
    }

    fn registers(self) -> [Option<Xmm>; 3] {
        match self {
            Self::Load { destination, .. }
            | Self::ScalarLoad { destination, .. }
            | Self::SignedToScalar { destination, .. }
            | Self::Shift { destination, .. }
            | Self::Zero { destination, .. }
            | Self::Dword {
                destination,
                source: PackedLocation::Memory { .. },
                ..
            }
            | Self::Convert {
                destination,
                source: PackedLocation::Memory { .. },
                ..
            } => [Some(destination), None, None],
            Self::Copy {
                destination,
                source,
                ..
            }
            | Self::Dword {
                destination,
                source: PackedLocation::Register { register: source },
                ..
            }
            | Self::Convert {
                destination,
                source: PackedLocation::Register { register: source },
                ..
            }
            | Self::NarrowF16 {
                destination:
                    PackedLocation::Register {
                        register: destination,
                    },
                source,
                ..
            } => [Some(destination), Some(source), None],
            Self::Float {
                destination,
                source,
                form,
                operator,
                ..
            } => [
                Some(destination),
                match source {
                    PackedLocation::Register { register } => Some(register),
                    PackedLocation::Memory { .. } => None,
                },
                operator.second(form),
            ],
            Self::ScalarMerge {
                destination,
                merge,
                source,
                ..
            } => [Some(destination), Some(source), Some(merge)],
            Self::UnsignedToScalar {
                destination, merge, ..
            } => [Some(destination), Some(merge), None],
            Self::ScalarToSigned { source, .. } | Self::ScalarToUnsigned { source, .. } => {
                [None, scalar_register(source), None]
            }
            Self::ScalarCompare { left, right, .. } => [None, Some(left), scalar_register(right)],
            Self::Store { source, .. }
            | Self::ScalarStore { source, .. }
            | Self::NarrowF16 {
                destination: PackedLocation::Memory { .. },
                source,
                ..
            } => [None, Some(source), None],
            Self::Restore {
                destination,
                vex: true,
            } => [Some(destination), None, None],
            Self::Save(_)
            | Self::Restore { .. }
            | Self::ZeroUpper
            | Self::ZeroAll
            | Self::Mxcsr { .. } => [None; 3],
        }
    }

    fn apply(self, flow: &mut Flow) -> bool {
        if let [Some(destination), ..] = self.registers() {
            flow.original &= !(1 << destination as usize);
        }
        let known = &mut flow.known;
        match self {
            Self::Store { source, memory } => {
                return known[source as usize] & bytes(memory.width) == bytes(memory.width);
            }
            Self::ScalarStore { source, width, .. } => {
                let lanes = scalar_bytes(width);
                return known[source as usize] & lanes == lanes;
            }
            Self::ScalarLoad {
                destination, vex, ..
            } => {
                write(known, destination, VectorWidth::W128, vex, LOW_HALF);
            }
            Self::ScalarMerge {
                destination,
                merge,
                source,
                width,
                vex,
            } => {
                let low = scalar_bytes(width);
                let result = (known[source as usize] & low) | (known[merge as usize] & !low);
                write(known, destination, VectorWidth::W128, vex, result);
            }
            Self::Load {
                destination,
                memory,
                vex,
            } => {
                write(known, destination, memory.width, vex, u32::MAX);
            }
            Self::Copy {
                destination,
                source,
                width,
                vex,
            } => {
                let result = known[source as usize];
                write(known, destination, width, vex, result);
            }
            Self::Zero { destination, width } => {
                write(known, destination, width, false, u32::MAX);
            }
            Self::ZeroUpper => known.iter_mut().for_each(|register| *register |= !LOW_HALF),
            Self::ZeroAll => {
                known.fill(u32::MAX);
                flow.original = 0;
            }
            Self::Save(register) => {
                let bit = 1 << register as usize;
                if flow.original & bit == 0 {
                    return false;
                }
                flow.saved |= bit;
            }
            Self::Restore { destination, vex } => {
                let bit = 1 << destination as usize;
                if flow.saved & bit == 0 {
                    return false;
                }
                flow.original |= bit;
                // The caller's low half is preserved by the C ABI. Its bits
                // are unknown to the C locals, even after a valid restore.
                write(known, destination, VectorWidth::W128, vex, 0);
            }
            Self::Dword {
                destination,
                source,
                ..
            } => {
                let right = match source {
                    PackedLocation::Register { register } => known[register as usize],
                    PackedLocation::Memory { .. } => LOW_HALF,
                };
                let both = known[destination as usize] & right;
                let result = (0..4)
                    .map(|lane| 0x0f << (lane * 4))
                    .filter(|&lane| both & lane == lane)
                    .fold(0, |mask, lane| mask | lane);
                write(known, destination, VectorWidth::W128, false, result);
            }
            Self::Float {
                destination,
                source,
                form,
                operator,
                element,
            } => {
                let (lanes, width) = match form {
                    FloatForm::Packed { width, .. } => (bytes(width), width),
                    FloatForm::Scalar { .. } => (scalar_bytes(element), VectorWidth::W128),
                };
                let defined = |register: Xmm| known[register as usize] & lanes == lanes;
                // A consumed lane must be defined even when only an exception
                // or an MXCSR status flag would make its value observable.
                if (operator.reads_merge()
                    && form.merge().is_some_and(|register| !defined(register)))
                    || matches!(operator, FloatOperation::Fused { second, .. } if !defined(second))
                    || matches!(source, PackedLocation::Register { register } if !defined(register))
                {
                    return false;
                }
                let result = match form {
                    FloatForm::Scalar { merge } => {
                        let written = if let FloatOperation::ScalarConvert { output, .. } = operator
                        {
                            scalar_bytes(output)
                        } else {
                            lanes
                        };
                        known[merge as usize] | written
                    }
                    FloatForm::Packed { .. } => u32::MAX,
                };
                write(known, destination, width, operator.vex(), result);
            }
            Self::SignedToScalar {
                destination, width, ..
            } => {
                let result = known[destination as usize] | scalar_bytes(width);
                write(known, destination, VectorWidth::W128, false, result);
            }
            Self::UnsignedToScalar {
                destination,
                merge,
                width,
                ..
            } => {
                let result = known[merge as usize] | scalar_bytes(width);
                write(known, destination, VectorWidth::W128, true, result);
            }
            Self::ScalarToSigned { source, width, .. }
            | Self::ScalarToUnsigned { source, width, .. } => {
                return scalar_defined(known, source, width);
            }
            Self::ScalarCompare {
                left, right, width, ..
            } => {
                let lanes = scalar_bytes(width);
                return known[left as usize] & lanes == lanes
                    && scalar_defined(known, right, width);
            }
            Self::Convert {
                destination,
                source,
                conversion,
            } => {
                let required = match conversion.input {
                    ConversionInput::Quadword => scalar_bytes(ScalarWidth::W64),
                    ConversionInput::Vector(width) => bytes(width),
                };
                if matches!(source, PackedLocation::Register { register }
                    if known[register as usize] & required != required)
                {
                    return false;
                }
                // A narrowing conversion defines the remainder of its XMM
                // output as zero. Legacy forms preserve the high YMM half.
                write(
                    known,
                    destination,
                    conversion.output,
                    conversion.vex,
                    u32::MAX,
                );
            }
            Self::NarrowF16 {
                destination,
                source,
                width,
                ..
            } => {
                let required = bytes(width);
                if known[source as usize] & required != required {
                    return false;
                }
                if let PackedLocation::Register { register } = destination {
                    write(known, register, VectorWidth::W128, true, LOW_HALF);
                }
            }
            Self::Mxcsr { .. } => {}
            Self::Shift { destination, count } => {
                let count = u32::from(count.min(16));
                let result = ((known[destination as usize] & LOW_HALF) >> count)
                    | (LOW_HALF ^ (LOW_HALF >> count));
                write(known, destination, VectorWidth::W128, false, result);
            }
        }
        true
    }
}

fn scalar_location(location: ScalarLocation) -> PackedLocation {
    match location {
        ScalarLocation::Xmm { register } => PackedLocation::Register { register },
        ScalarLocation::Memory { address } => PackedLocation::Memory { address },
    }
}

fn scalar_register(location: ScalarLocation) -> Option<Xmm> {
    match location {
        ScalarLocation::Xmm { register } => Some(register),
        ScalarLocation::Memory { .. } => None,
    }
}

fn scalar_defined(known: &Known, location: ScalarLocation, width: ScalarWidth) -> bool {
    let lanes = scalar_bytes(width);
    scalar_register(location).is_none_or(|register| known[register as usize] & lanes == lanes)
}

fn scalar_bytes(width: ScalarWidth) -> u32 {
    (1 << (width.width().bits() / 8)) - 1
}

fn bytes(width: VectorWidth) -> u32 {
    match width {
        VectorWidth::W128 => LOW_HALF,
        VectorWidth::W256 => u32::MAX,
    }
}

fn write(known: &mut Known, destination: Xmm, width: VectorWidth, vex: bool, result: u32) {
    let mask = bytes(width);
    let old = &mut known[destination as usize];
    let upper = if vex { u32::MAX } else { *old };
    *old = (upper & !mask) | (result & mask);
}

#[derive(Default)]
pub(super) struct Packed {
    effects: BTreeMap<u64, Effect>,
    registers: BTreeSet<usize>,
    rhs_lanes: usize,
    scalar_quad_read: bool,
    float_hooks: BTreeSet<String>,
    scalar_result: Option<ScalarWidth>,
    scalar_inputs: BTreeMap<usize, (String, ScalarWidth)>,
    abi_slots: [Option<i64>; TRACKED],
    image_operands: BTreeMap<u64, (Address, u32)>,
}

impl Packed {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        stack: &StackEvidence<'_>,
        ast: &FunctionAst,
        calls: Option<&Calls>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let ir = layout.function;
        let scalar_result = ast.signature.scalar_result;
        let mut plan = Self::default();
        let mut initial = Flow::ENTRY;
        for parameter in &ast.signature.parameters {
            let variable = &ast.variables[parameter.0 as usize];
            if let Some((register, width)) = scalar_parameter(variable) {
                if stack.scalar_arguments[register] != Some(width) {
                    return Ok(Self::default());
                }
                plan.scalar_inputs
                    .insert(register, (variable.name.clone(), width));
                plan.registers.insert(register);
                initial.known[register] = scalar_bytes(width);
                plan.float_hooks.insert(match width {
                    ScalarWidth::W32 => {
                        "extern uint32_t aletheia_f32_to_bits(float value);".to_owned()
                    }
                    ScalarWidth::W64 => {
                        "extern uint64_t aletheia_f64_to_bits(double value);".to_owned()
                    }
                });
            }
        }
        if scalar_result.is_none()
            && plan.scalar_inputs.is_empty()
            && let Some(saves) = Self::abi_saves(layout, stack, cancel)?
        {
            return Ok(saves);
        }
        if scalar_result.is_none()
            && plan.scalar_inputs.is_empty()
            && !ir.instructions.iter().any(|instruction| {
                Effect::decode(&instruction.operation).is_some_and(|effect| {
                    !matches!(
                        effect,
                        Effect::ZeroUpper
                            | Effect::ScalarLoad { .. }
                            | Effect::ScalarStore { .. }
                            | Effect::ScalarMerge { .. }
                    )
                })
            })
        {
            return Ok(Self::default());
        }
        let mut effects = Vec::with_capacity(ir.instructions.len());
        let mut save_offsets: [Option<i64>; TRACKED] = [None; TRACKED];
        let mut framed = false;
        let mut ordinary_frame_ops = false;
        let mut other_memory = false;
        let mut has_calls = false;
        let mut loader_slots = None;
        let rsp = RegSet::gpr(Gpr::Rsp);
        for (at, instruction) in ir.instructions.iter().enumerate() {
            cancel.check()?;
            let operation = &instruction.operation;
            let gpr = liveness::effects(operation);
            if gpr.control == liveness::Control::Barrier {
                if !matches!(operation, Operation::Call { .. })
                    || !calls
                        .and_then(|calls| calls.get(instruction.source.va))
                        .is_some_and(|call| {
                            !call.imported()
                                && call.returns_with_abi_frame(layout, stack.states, at)
                        })
                {
                    return Ok(Self::default());
                }
                has_calls = true;
                other_memory = true;
                effects.push(None);
                continue;
            }
            if gpr.control == liveness::Control::Transfer {
                let successors = ir.successors(instruction);
                if successors.unresolved
                    || successors.addresses().any(|va| layout.index(va).is_none())
                {
                    return Ok(Self::default());
                }
            }
            let mut effect = Effect::decode(operation);
            if gpr.control != liveness::Control::Return && rsp.intersects(gpr.uses.union(gpr.defs))
            {
                framed = true;
                if fixed_rsp_adjustment(operation).is_none()
                    && let Some(original) = effect
                {
                    let Some((register, offset, save)) = stack_access(original, stack, at) else {
                        return Ok(Self::default());
                    };
                    let register_index = register as usize;
                    if save_offsets.iter().enumerate().any(|(index, &previous)| {
                        previous.is_some_and(|previous| {
                            if index == register_index {
                                previous != offset
                            } else {
                                previous.abs_diff(offset) < 16
                            }
                        })
                    }) {
                        return Ok(Self::default());
                    }
                    save_offsets[register_index] = Some(offset);
                    effect = Some(save);
                } else {
                    ordinary_frame_ops |= fixed_rsp_adjustment(operation).is_none();
                }
            }
            if let Some(effect) = effect {
                let registers = effect.registers();
                if registers
                    .into_iter()
                    .flatten()
                    .any(|xmm| xmm as usize >= TRACKED)
                {
                    return Ok(Self::default());
                }
                if let Some(address) = effect.memory_address()
                    && !entry_memory(layout, ssa, at, address)
                {
                    let (memory, writes) = match effect {
                        Effect::Load { memory, .. } => (memory, false),
                        Effect::Store { memory, .. } => (memory, true),
                        _ => return Ok(Self::default()),
                    };
                    if let Some(rva) = stack.image.and_then(|image| {
                        image.pc_relative_access_rva(
                            instruction.source,
                            address,
                            u32::from(memory.width.bytes()),
                            writes,
                            &mut loader_slots,
                        )
                    }) {
                        plan.image_operands
                            .insert(instruction.source.va, (address, rva));
                    } else if !derived_entry_memory(layout, ssa, at, memory) {
                        return Ok(Self::default());
                    }
                }
                plan.effects.insert(instruction.source.va, effect);
                plan.registers
                    .extend(registers.into_iter().flatten().map(|xmm| xmm as usize));
                match effect {
                    Effect::Dword {
                        source: PackedLocation::Memory { .. },
                        ..
                    } => {
                        plan.rhs_lanes = plan.rhs_lanes.max(4);
                    }
                    Effect::Float {
                        source,
                        form,
                        operator,
                        element,
                        ..
                    } => {
                        if matches!(source, PackedLocation::Memory { .. }) {
                            plan.rhs_lanes = 8;
                            plan.scalar_quad_read |= matches!(form, FloatForm::Scalar { .. })
                                && element == ScalarWidth::W64;
                        }
                        let hook = float_hook(operator, form, element);
                        let args = if matches!(operator, FloatOperation::Mask { .. }) {
                            "void *out, void *left, void *right, uint32_t predicate"
                        } else if matches!(operator, FloatOperation::Fused { .. }) {
                            "void *accumulator, void *second, void *third"
                        } else if form.merge().is_some() {
                            "void *out, void *left, void *right"
                        } else {
                            "void *out, void *source"
                        };
                        plan.float_hooks
                            .insert(format!("extern void {hook}({args});"));
                    }
                    Effect::SignedToScalar { source, width, .. } => {
                        let bits = source.width().bits();
                        let hook = signed_to_scalar_hook(source.width(), width);
                        plan.float_hooks.insert(format!(
                            "extern void {hook}(void *out, uint{bits}_t source);"
                        ));
                    }
                    Effect::ScalarToSigned {
                        destination,
                        source,
                        width,
                        truncate,
                    } => {
                        plan.require_scalar_rhs(source, width);
                        let result = destination.part.width();
                        let hook = scalar_to_signed_hook(width, result, truncate);
                        plan.float_hooks.insert(format!(
                            "extern uint{}_t {hook}(void *source);",
                            result.bits()
                        ));
                    }
                    Effect::UnsignedToScalar {
                        source,
                        width,
                        rounding,
                        ..
                    } => {
                        let hook = unsigned_to_scalar_hook(source.width(), width, rounding);
                        plan.float_hooks.insert(format!(
                            "extern void {hook}(void *out, void *merge, uint{}_t source);",
                            source.width().bits()
                        ));
                    }
                    Effect::ScalarToUnsigned {
                        destination,
                        source,
                        width,
                        rounding,
                    } => {
                        plan.require_scalar_rhs(source, width);
                        let result = destination.part.width();
                        let hook = scalar_to_unsigned_hook(width, result, rounding);
                        plan.float_hooks.insert(format!(
                            "extern uint{}_t {hook}(void *source);",
                            result.bits()
                        ));
                    }
                    Effect::ScalarCompare {
                        right, width, mode, ..
                    } => {
                        plan.require_scalar_rhs(right, width);
                        let hook = scalar_compare_hook(width, mode);
                        plan.float_hooks
                            .insert(format!("extern uint32_t {hook}(void *left, void *right);"));
                    }
                    Effect::ScalarLoad {
                        width: ScalarWidth::W64,
                        ..
                    } => {
                        plan.scalar_quad_read = true;
                    }
                    Effect::Convert {
                        source, conversion, ..
                    } => {
                        if matches!(source, PackedLocation::Memory { .. }) {
                            plan.rhs_lanes = 8;
                            plan.scalar_quad_read |=
                                matches!(conversion.input, ConversionInput::Quadword);
                        }
                        let hook = conversion.hook();
                        plan.float_hooks
                            .insert(format!("extern void {hook}(void *out, void *source);"));
                    }
                    Effect::NarrowF16 {
                        destination, width, ..
                    } => {
                        let store = matches!(destination, PackedLocation::Memory { .. });
                        let hook = narrow_f16_hook(width, store);
                        let output = if store {
                            "uint64_t address"
                        } else {
                            "void *out"
                        };
                        plan.float_hooks.insert(format!(
                            "extern void {hook}({output}, void *source, uint32_t rounding);"
                        ));
                    }
                    Effect::Mxcsr { store, .. } => {
                        let hook = mxcsr_hook(store);
                        plan.float_hooks
                            .insert(format!("extern void {hook}(uint64_t address);"));
                    }
                    _ => {}
                }
            } else if crate::ir::evaluate::supports_vector_effect(operation) {
                return Ok(Self::default());
            } else if gpr.control != liveness::Control::Return {
                other_memory |= gpr.reads_memory || gpr.writes_memory;
            }
            effects.push(effect);
        }
        // Integer hooks specify the GPR interface. Floating-point environment
        // and scalar XMM arguments/results would need a separate call contract.
        if has_calls && (!plan.float_hooks.is_empty() || scalar_result.is_some()) {
            return Ok(Self::default());
        }
        // Keep vector save slots isolated. With ordinary GPR frames and no
        // vector slots, Stack::prove checks the frame, saves and live flags.
        let vector_saves = save_offsets.iter().any(Option::is_some);
        if framed
            && (if vector_saves {
                ordinary_frame_ops || other_memory
            } else {
                !matches!(stack.unwind, UnwindReport::Matched { .. })
            })
        {
            return Ok(Self::default());
        }
        if !plan.image_operands.is_empty() {
            let image = stack.image.expect("a mapped operand has an image");
            if !image.has_read_only_code(cancel)? {
                return Ok(Self::default());
            }
            // Keep any ordinary direct memory operands in this projection
            // relative to the same image as the vector operations.
            for instruction in &ir.instructions {
                cancel.check()?;
                let Some((address, width)) =
                    super::stack::memory_operand(&instruction.operation, None)
                else {
                    continue;
                };
                if address.base.is_some() || address.index.is_some() {
                    continue;
                }
                let writes = liveness::effects(&instruction.operation).writes_memory;
                let Some(rva) = image.pc_relative_access_rva(
                    instruction.source,
                    address,
                    width.bits() / 8,
                    writes,
                    &mut loader_slots,
                ) else {
                    return Ok(Self::default());
                };
                plan.image_operands
                    .insert(instruction.source.va, (address, rva));
            }
        }
        let Some(entry) = layout.index(ir.entry_va) else {
            return Ok(Self::default());
        };
        let mut reaching = vec![None; effects.len()];
        reaching[entry] = Some(initial);
        let mut queued = vec![false; effects.len()];
        queued[entry] = true;
        let mut pending = VecDeque::from([entry]);
        // At a join, bytes may only become less known. Loops reach a fixed
        // point without treating an unvisited predecessor as an input.
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            queued[at] = false;
            let mut state = reaching[at].expect("a queued instruction has a reaching state");
            if effects[at].is_some_and(|effect| !effect.apply(&mut state)) {
                return Ok(Self::default());
            }
            let operation = &ir.instructions[at].operation;
            if matches!(operation, Operation::Call { .. }) {
                // Only bytes established along each returning path can be
                // observed after the call. The integer hook supplies no lanes.
                state.known.fill(0);
            }
            if matches!(operation, Operation::Return { .. })
                && (state.original != NONVOLATILE
                    || scalar_result.is_some_and(|width| {
                        let bytes = scalar_bytes(width);
                        state.known[Xmm::Xmm0 as usize] & bytes != bytes
                    }))
            {
                return Ok(Self::default());
            }
            if let Some(delta) = fixed_rsp_adjustment(operation) {
                let Some(next_rsp) = stack
                    .states
                    .get(at)
                    .and_then(|state| state.rsp)
                    .and_then(|rsp| rsp.checked_add(delta))
                else {
                    return Ok(Self::default());
                };
                for (register, offset) in save_offsets.iter().enumerate() {
                    if offset.is_some_and(|offset| offset < next_rsp) {
                        state.saved &= !(1 << register);
                    }
                }
            }
            for &next in layout.successors(at) {
                let merged = reaching[next].map_or(state, |old| old.meet(state));
                if reaching[next] != Some(merged) {
                    reaching[next] = Some(merged);
                    if !std::mem::replace(&mut queued[next], true) {
                        pending.push_back(next);
                    }
                }
            }
        }
        if let Some(width) = scalar_result {
            plan.scalar_result = Some(width);
            plan.registers.insert(Xmm::Xmm0 as usize);
            plan.float_hooks.insert(match width {
                ScalarWidth::W32 => {
                    "extern float aletheia_f32_from_bits(uint32_t bits);".to_owned()
                }
                ScalarWidth::W64 => {
                    "extern double aletheia_f64_from_bits(uint64_t bits);".to_owned()
                }
            });
        }
        Ok(plan)
    }

    // Only matched unwind stores and their corresponding legacy restores
    // are bookkeeping. Stack::prove checks slot lifetime, confined writes and
    // calls, and balanced saves on every returning path before they are elided.
    fn abi_saves(
        layout: &Layout<'_>,
        stack: &StackEvidence<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let UnwindReport::Matched { info } = stack.unwind else {
            return Ok(None);
        };
        let mut stores = BTreeMap::new();
        for action in &info.actions {
            if let crate::pe::unwind::Operation::SaveVector { register, .. } = action.operation
                && stores
                    .insert(u64::from(action.end_offset), register)
                    .is_some()
            {
                return Ok(None);
            }
        }
        if stores.is_empty() {
            return Ok(None);
        }

        let mut plan = Self::default();
        let mut restores = Vec::new();
        let ir = layout.function;
        for (at, instruction) in ir.instructions.iter().enumerate() {
            cancel.check()?;
            let operation = &instruction.operation;
            if !crate::ir::evaluate::supports_vector_effect(operation) {
                continue;
            }
            if !matches!(
                operation,
                Operation::StoreXmm { .. } | Operation::LoadXmm { .. }
            ) {
                return Ok(None);
            }
            let Some((register, slot, effect)) =
                Effect::decode(operation).and_then(|effect| stack_access(effect, stack, at))
            else {
                return Ok(None);
            };
            if matches!(effect, Effect::Save(_)) {
                let Some(end) = instruction
                    .source
                    .next_va()
                    .and_then(|va| va.checked_sub(ir.entry_va))
                else {
                    return Ok(None);
                };
                if stores.remove(&end) != Some(register as u8) {
                    return Ok(None);
                }
                plan.abi_slots[register as usize] = Some(slot);
            } else {
                restores.push((register, slot));
            }
            plan.effects.insert(instruction.source.va, effect);
        }
        if !stores.is_empty()
            || restores
                .iter()
                .any(|&(register, slot)| plan.abi_slots[register as usize] != Some(slot))
        {
            return Ok(None);
        }
        for slot in stack.slots {
            cancel.check()?;
            let Some(bytes) = slot.bytes() else {
                // Vector slots are private across calls. Other projections
                // can materialize addresses of the current frame.
                return Ok(None);
            };
            let start = slot.entry_offset;
            let end = start.saturating_add(i64::from(bytes));
            if plan
                .abi_slots
                .iter()
                .flatten()
                .any(|&save| start < save + 16 && end > save)
                && (bytes != 16
                    || !slot
                        .accesses
                        .iter()
                        .all(|access| plan.saves_or_restores(access.source.va)))
            {
                return Ok(None);
            }
        }
        Ok(Some(plan))
    }

    pub(super) fn abi_slots(&self) -> &[Option<i64>; TRACKED] {
        &self.abi_slots
    }

    pub(super) fn enabled(&self) -> bool {
        !self.effects.is_empty()
    }

    fn require_scalar_rhs(&mut self, location: ScalarLocation, width: ScalarWidth) {
        if matches!(location, ScalarLocation::Memory { .. }) {
            self.rhs_lanes = 8;
            self.scalar_quad_read |= width == ScalarWidth::W64;
        }
    }

    pub(super) fn proves_scalar_result(&self) -> bool {
        self.scalar_result.is_some()
    }

    pub(super) fn scalar_result_value(&self, width: ScalarWidth) -> Option<String> {
        if self.scalar_result != Some(width) {
            return None;
        }
        let register = name(Xmm::Xmm0);
        Some(match width {
            ScalarWidth::W32 => format!("aletheia_f32_from_bits({register}[0])"),
            ScalarWidth::W64 => format!("aletheia_f64_from_bits({})", quad_bits(&register)),
        })
    }

    pub(super) fn represents(&self, va: u64) -> bool {
        self.effects.contains_key(&va)
    }

    pub(super) fn image_operand(&self, va: u64, address: Address) -> Option<u32> {
        let &(operand, rva) = self.image_operands.get(&va)?;
        (address == operand).then_some(rva)
    }

    pub(super) fn proves_memory(&self, va: u64) -> bool {
        self.effects
            .get(&va)
            .is_some_and(|effect| effect.memory_address().is_some())
    }

    pub(super) fn proves_argument_memory(&self, va: u64) -> bool {
        self.proves_memory(va) && !self.image_operands.contains_key(&va)
    }

    pub(super) fn saves_or_restores(&self, va: u64) -> bool {
        matches!(
            self.effects.get(&va),
            Some(Effect::Save(_) | Effect::Restore { .. })
        )
    }

    pub(super) fn declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.registers
            .iter()
            .map(|&reg| format!("uint32_t packed_{reg}[8] = {{0}};"))
            .chain(
                (self.rhs_lanes != 0)
                    .then(|| format!("uint32_t packed_rhs[{}] = {{0}};", self.rhs_lanes)),
            )
            .chain(
                self.scalar_quad_read
                    .then(|| "uint64_t packed_scalar;".to_owned()),
            )
            .chain(self.float_hooks.iter().cloned())
            .chain(self.scalar_inputs.iter().flat_map(
                |(register, (parameter, width))| match width {
                    ScalarWidth::W32 => vec![format!(
                        "packed_{register}[0] = aletheia_f32_to_bits({parameter});"
                    )],
                    ScalarWidth::W64 => vec![
                        format!(
                            "uint64_t packed_input_{register} = aletheia_f64_to_bits({parameter});"
                        ),
                        format!("packed_{register}[0] = (uint32_t)packed_input_{register};"),
                        format!(
                            "packed_{register}[1] = (uint32_t)(packed_input_{register} >> 32);"
                        ),
                    ],
                },
            ))
    }
}

fn stack_access(
    effect: Effect,
    stack: &StackEvidence<'_>,
    at: usize,
) -> Option<(Xmm, i64, Effect)> {
    let (register, memory, save) = match effect {
        Effect::Load {
            destination,
            memory,
            vex,
        } => (destination, memory, Effect::Restore { destination, vex }),
        Effect::Store { source, memory } => (source, memory, Effect::Save(source)),
        _ => return None,
    };
    if !(Xmm::Xmm6 as usize..TRACKED).contains(&(register as usize))
        || memory.width != VectorWidth::W128
        || memory.address.base != Some(Gpr::Rsp)
        || memory.address.width != AddressWidth::W64
        || memory.address.index.is_some()
    {
        return None;
    }
    let rsp = stack.states.get(at)?.rsp?;
    let offset = rsp.checked_add(memory.address.displacement as i64)?;
    (offset >= rsp && offset <= -16 && (!memory.aligned || offset.rem_euclid(16) == 8))
        .then_some((register, offset, save))
}

// The leaf never materializes its stack address. The runtime accesses each
// memory operand based on an incoming Win64 argument as one native vector.
fn entry_memory(layout: &Layout<'_>, ssa: &Ssa, at: usize, address: Address) -> bool {
    let Some(base) = address.base else {
        return false;
    };
    if !valid_address(address) || address.width != AddressWidth::W64 || address.index.is_some() {
        return false;
    }
    let register = Register {
        parent: base,
        part: RegisterPart::Full64,
    };
    match value_origin(layout, ssa, at, register) {
        ValueOrigin::Forwarded => ARGUMENT_REGISTERS.contains(&base),
        ValueOrigin::ForwardedRegister { input, .. } => {
            input.part == RegisterPart::Full64 && ARGUMENT_REGISTERS.contains(&input.parent)
        }
        _ => false,
    }
}

// Follow the exact full-width definition of an address derived from an
// entry argument. The access is still evaluated at runtime at its original
// width. The conventional frame separation contract (A2) is unchanged.
fn derived_entry_memory(layout: &Layout<'_>, ssa: &Ssa, mut at: usize, memory: Memory) -> bool {
    let mut address = memory.address;
    let mut displacement = 0_i64;
    for _ in 0..16 {
        if !valid_address(address) || address.width != AddressWidth::W64 || address.index.is_some()
        {
            return false;
        }
        let Some(base) = address.base else {
            return false;
        };
        let Some(offset) = displacement.checked_add(address.displacement as i64) else {
            return false;
        };
        displacement = offset;
        let Some((register, definition)) = ssa
            .register(at, base)
            .and_then(|definition| full_register_origin(layout, ssa, base, definition))
        else {
            return false;
        };
        match definition {
            Definition::Entry => {
                return ARGUMENT_REGISTERS.contains(&register)
                    && u32::try_from(displacement)
                        .ok()
                        .and_then(|offset| offset.checked_add(u32::from(memory.width.bytes())))
                        .is_some();
            }
            Definition::Write(write) => {
                let Operation::Address {
                    destination,
                    address: next,
                } = layout.function.instructions[write].operation
                else {
                    return false;
                };
                if destination.parent != register || destination.part != RegisterPart::Full64 {
                    return false;
                }
                address = next;
                at = write;
            }
            Definition::Phi(_) => return false,
        }
    }
    false
}

fn lanes(width: VectorWidth) -> usize {
    usize::from(width.bytes() / 4)
}

fn name(register: Xmm) -> String {
    format!("packed_{}", register as usize)
}

fn quad_bits(register: &str) -> String {
    format!("((uint64_t){register}[1] << 32) | (uint64_t){register}[0]")
}

fn dword(operator: PackedDwordOperator, left: &str, right: &str) -> String {
    match operator {
        PackedDwordOperator::AddWrapping => format!("{left} + {right}"),
        PackedDwordOperator::MultiplyLow => format!("{left} * {right}"),
        PackedDwordOperator::SignedMinimum | PackedDwordOperator::SignedMaximum => {
            let relation = if operator == PackedDwordOperator::SignedMinimum {
                "<"
            } else {
                ">"
            };
            format!(
                "(({left} ^ 0x80000000u) {relation} ({right} ^ 0x80000000u) ? {left} : {right})"
            )
        }
    }
}

fn float_hook(operator: FloatOperation, form: FloatForm, element: ScalarWidth) -> String {
    let suffix = match (form, element) {
        (FloatForm::Packed { width, .. }, ScalarWidth::W32) => format!("ps{}", vector_bits(width)),
        (FloatForm::Packed { width, .. }, ScalarWidth::W64) => format!("pd{}", vector_bits(width)),
        (FloatForm::Scalar { .. }, ScalarWidth::W32) => "ss".to_owned(),
        (FloatForm::Scalar { .. }, ScalarWidth::W64) => "sd".to_owned(),
    };
    let operation = match operator {
        FloatOperation::Fused {
            operator, order, ..
        } => {
            let family = match operator {
                FmaOperator::MultiplyAdd => "vfmadd",
                FmaOperator::MultiplySubtract => "vfmsub",
                FmaOperator::NegativeMultiplyAdd => "vfnmadd",
                FmaOperator::NegativeMultiplySubtract => "vfnmsub",
                FmaOperator::MultiplyAddSubtract => "vfmaddsub",
                FmaOperator::MultiplySubtractAdd => "vfmsubadd",
            };
            let order = match order {
                FmaOrder::Order132 => 132,
                FmaOrder::Order213 => 213,
                FmaOrder::Order231 => 231,
            };
            return format!("aletheia_{family}{order}{suffix}");
        }
        FloatOperation::Arithmetic { operator, vex } => {
            let encoding = if vex { "avx" } else { "sse" };
            let name = match operator {
                ScalarOperator::Add => "add",
                ScalarOperator::Subtract => "sub",
                ScalarOperator::Multiply => "mul",
                ScalarOperator::Divide => "div",
                ScalarOperator::Minimum => "min",
                ScalarOperator::Maximum => "max",
            };
            return format!("aletheia_{encoding}_{name}_{suffix}");
        }
        FloatOperation::Sqrt { vex: true } => "avx_sqrt",
        FloatOperation::Sqrt { vex: false } => "sse_sqrt",
        FloatOperation::ScalarConvert { output, vex } => {
            let prefix = if vex { "vcvt" } else { "cvt" };
            return format!(
                "aletheia_{prefix}{}2{}",
                scalar_suffix(element),
                scalar_suffix(output)
            );
        }
        FloatOperation::Mask { vex: true, .. } => "vcmp_mask",
        FloatOperation::Mask { vex: false, .. } => "cmp_mask",
        FloatOperation::Estimate {
            operation: FloatEstimate::Reciprocal,
            vex: false,
        } => "rcp",
        FloatOperation::Estimate {
            operation: FloatEstimate::ReciprocalSquareRoot,
            vex: false,
        } => "rsqrt",
        FloatOperation::Estimate {
            operation: FloatEstimate::Reciprocal,
            vex: true,
        } => "avx_rcp",
        FloatOperation::Estimate {
            operation: FloatEstimate::ReciprocalSquareRoot,
            vex: true,
        } => "avx_rsqrt",
    };
    format!("aletheia_{operation}_{suffix}")
}

fn mxcsr_hook(store: bool) -> &'static str {
    if store {
        "aletheia_store_mxcsr"
    } else {
        "aletheia_load_mxcsr"
    }
}

fn vector_bits(width: VectorWidth) -> u32 {
    u32::from(width.bytes()) * 8
}

fn narrow_f16_hook(width: VectorWidth, store: bool) -> String {
    let prefix = if store {
        "aletheia_store_f16_"
    } else {
        "aletheia_vcvtps2ph"
    };
    format!("{prefix}{}", vector_bits(width))
}

fn scalar_suffix(width: ScalarWidth) -> &'static str {
    match width {
        ScalarWidth::W32 => "ss",
        ScalarWidth::W64 => "sd",
    }
}

fn signed_to_scalar_hook(input: Width, output: ScalarWidth) -> String {
    format!("aletheia_cvtsi{}{}", input.bits(), scalar_suffix(output))
}

fn scalar_to_signed_hook(input: ScalarWidth, output: Width, truncate: bool) -> String {
    let prefix = if truncate { "cvtt" } else { "cvt" };
    format!(
        "aletheia_{prefix}{}2si{}",
        scalar_suffix(input),
        output.bits()
    )
}

fn embedded_suffix(rounding: EmbeddedRounding) -> &'static str {
    match rounding {
        EmbeddedRounding::NearestEven => "_rn",
        EmbeddedRounding::Down => "_rd",
        EmbeddedRounding::Up => "_ru",
        EmbeddedRounding::TowardZero => "_rz",
    }
}

fn unsigned_to_scalar_hook(
    input: Width,
    output: ScalarWidth,
    rounding: Option<EmbeddedRounding>,
) -> String {
    format!(
        "aletheia_vcvtusi2{}_u{}{}",
        scalar_suffix(output),
        input.bits(),
        rounding.map_or("", embedded_suffix)
    )
}

fn scalar_to_unsigned_hook(
    input: ScalarWidth,
    output: Width,
    rounding: FloatToUnsignedRounding,
) -> String {
    let (instruction, suffix) = match rounding {
        FloatToUnsignedRounding::Mxcsr => ("vcvt", ""),
        FloatToUnsignedRounding::Embedded { rounding } => ("vcvt", embedded_suffix(rounding)),
        FloatToUnsignedRounding::Truncate {
            suppress_exceptions: false,
        } => ("vcvtt", ""),
        FloatToUnsignedRounding::Truncate {
            suppress_exceptions: true,
        } => ("vcvtt", "_sae"),
    };
    format!(
        "aletheia_{instruction}{}2usi_u{}{suffix}",
        scalar_suffix(input),
        output.bits()
    )
}

fn scalar_compare_hook(width: ScalarWidth, mode: ScalarCompareMode) -> String {
    let prefix = match mode {
        ScalarCompareMode::Signaling => "comi",
        ScalarCompareMode::Quiet => "ucomi",
    };
    format!("aletheia_{prefix}{}", scalar_suffix(width))
}

impl Builder<'_> {
    pub(super) fn packed_effect(&mut self, va: u64) -> Option<Option<String>> {
        let effect = *self.packed.effects.get(&va)?;
        let mut operations = Vec::new();
        match effect {
            Effect::Load {
                destination,
                memory,
                vex,
            } => {
                let destination = name(destination);
                operations.push(self.vector_memory(va, "load", memory, &destination)?);
                if vex && memory.width == VectorWidth::W128 {
                    operations.extend((4..8).map(|lane| format!("{destination}[{lane}] = 0u")));
                }
            }
            Effect::Store { source, memory } => {
                operations.push(self.vector_memory(va, "store", memory, &name(source))?);
            }
            Effect::Copy {
                destination,
                source,
                width,
                vex,
            } => {
                let destination = name(destination);
                let source = name(source);
                if destination != source {
                    operations.extend(
                        (0..lanes(width))
                            .map(|lane| format!("{destination}[{lane}] = {source}[{lane}]")),
                    );
                }
                if vex && width == VectorWidth::W128 {
                    operations.extend((4..8).map(|lane| format!("{destination}[{lane}] = 0u")));
                }
            }
            Effect::Dword {
                destination,
                source,
                operator,
            } => {
                let destination = name(destination);
                let source = match source {
                    PackedLocation::Register { register } => name(register),
                    PackedLocation::Memory { .. } => {
                        operations.push(self.vector_memory(
                            va,
                            "load",
                            effect.memory()?,
                            "packed_rhs",
                        )?);
                        "packed_rhs".to_owned()
                    }
                };
                operations.extend((0..4).map(|lane| {
                    let left = format!("{destination}[{lane}]");
                    let right = format!("{source}[{lane}]");
                    format!("{left} = {}", dword(operator, &left, &right))
                }));
            }
            Effect::ScalarLoad {
                destination,
                address,
                width,
                vex,
            } => {
                let destination = name(destination);
                operations.push(self.scalar_load(va, address, width, &destination)?);
                let first = width.width().bits() / 32;
                let last = if vex { 8 } else { 4 };
                operations.extend((first..last).map(|lane| format!("{destination}[{lane}] = 0u")));
            }
            Effect::ScalarStore {
                source,
                address,
                width,
            } => {
                let source = name(source);
                let address = self.address(va, address)?;
                let bits = width.width().bits();
                let value = match width {
                    ScalarWidth::W32 => format!("{source}[0]"),
                    ScalarWidth::W64 => quad_bits(&source),
                };
                self.stores.insert(bits);
                operations.push(format!("store_u{bits}({address}, {value})"));
            }
            Effect::ScalarMerge {
                destination,
                source,
                merge,
                width,
                vex,
            } => {
                let destination_name = name(destination);
                let split = width.width().bits() / 32;
                if destination != source {
                    let source = name(source);
                    operations.extend(
                        (0..split)
                            .map(|lane| format!("{destination_name}[{lane}] = {source}[{lane}]")),
                    );
                }
                if destination != merge {
                    let merge = name(merge);
                    operations.extend(
                        (split..4)
                            .map(|lane| format!("{destination_name}[{lane}] = {merge}[{lane}]")),
                    );
                }
                if vex {
                    operations
                        .extend((4..8).map(|lane| format!("{destination_name}[{lane}] = 0u")));
                }
            }
            Effect::Float {
                destination,
                source,
                form,
                operator,
                element,
            } => {
                let destination = name(destination);
                let right = match source {
                    PackedLocation::Register { register } => name(register),
                    PackedLocation::Memory { address } => {
                        let load = match form {
                            FloatForm::Packed { .. } => {
                                self.vector_memory(va, "load", effect.memory()?, "packed_rhs")
                            }
                            FloatForm::Scalar { .. } => {
                                self.scalar_load(va, address, element, "packed_rhs")
                            }
                        };
                        operations.push(load?);
                        "packed_rhs".to_owned()
                    }
                };
                let hook = float_hook(operator, form, element);
                operations.push(match (operator.second(form), operator) {
                    (Some(register), FloatOperation::Mask { predicate, .. }) => {
                        format!(
                            "{hook}({destination}, {}, {right}, {}u)",
                            name(register),
                            predicate.immediate()
                        )
                    }
                    (Some(register), _) => {
                        format!("{hook}({destination}, {}, {right})", name(register))
                    }
                    (None, _) => format!("{hook}({destination}, {right})"),
                });
            }
            Effect::SignedToScalar {
                destination,
                source,
                width,
            } => {
                let hook = signed_to_scalar_hook(source.width(), width);
                let operand = self.value(va, Value::Read { location: source })?;
                operations.push(format!("{hook}({}, {operand})", name(destination)));
            }
            Effect::ScalarToSigned {
                destination,
                source,
                width,
                truncate,
            } => {
                let hook = scalar_to_signed_hook(width, destination.part.width(), truncate);
                let input = self.scalar_operand(va, source, width, &mut operations)?;
                let assignment = self.assign(va, destination, format!("{hook}({input})"))?;
                // A discarded integer result can still update MXCSR or trap.
                self.references.required = true;
                operations.push(assignment.strip_suffix(';')?.to_owned());
            }
            Effect::UnsignedToScalar {
                destination,
                merge,
                source,
                width,
                rounding,
            } => {
                let hook = unsigned_to_scalar_hook(source.width(), width, rounding);
                let operand = self.value(va, Value::Read { location: source })?;
                operations.push(format!(
                    "{hook}({}, {}, {operand})",
                    name(destination),
                    name(merge)
                ));
            }
            Effect::ScalarToUnsigned {
                destination,
                source,
                width,
                rounding,
            } => {
                let hook = scalar_to_unsigned_hook(width, destination.part.width(), rounding);
                let input = self.scalar_operand(va, source, width, &mut operations)?;
                let assignment = self.assign(va, destination, format!("{hook}({input})"))?;
                self.references.required = true;
                operations.push(assignment.strip_suffix(';')?.to_owned());
            }
            Effect::ScalarCompare {
                left,
                right,
                width,
                mode,
            } => {
                let hook = scalar_compare_hook(width, mode);
                let operand = self.scalar_operand(va, right, width, &mut operations)?;
                let flag = CapturedFlag::ScalarComparison;
                self.captures.emit_flag(va, flag);
                operations.push(format!(
                    "{} = {hook}({}, {operand})",
                    flag.name(),
                    name(left)
                ));
            }
            Effect::Convert {
                destination,
                source,
                conversion,
            } => {
                let right = match source {
                    PackedLocation::Register { register } => name(register),
                    PackedLocation::Memory { address } => {
                        let load = match conversion.input {
                            ConversionInput::Quadword => {
                                self.scalar_load(va, address, ScalarWidth::W64, "packed_rhs")
                            }
                            ConversionInput::Vector(_) => {
                                self.vector_memory(va, "load", effect.memory()?, "packed_rhs")
                            }
                        };
                        operations.push(load?);
                        "packed_rhs".to_owned()
                    }
                };
                operations.push(format!(
                    "{}({}, {right})",
                    conversion.hook(),
                    name(destination)
                ));
            }
            Effect::NarrowF16 {
                destination,
                source,
                width,
                rounding,
            } => {
                let (output, store) = match destination {
                    PackedLocation::Register { register } => (name(register), false),
                    PackedLocation::Memory { address } => (self.address(va, address)?, true),
                };
                let control = match rounding {
                    F16Rounding::NearestEven => 0,
                    F16Rounding::Down => 1,
                    F16Rounding::Up => 2,
                    F16Rounding::TowardZero => 3,
                    F16Rounding::Mxcsr => 4,
                };
                operations.push(format!(
                    "{}({output}, {}, {control}u)",
                    narrow_f16_hook(width, store),
                    name(source)
                ));
            }
            Effect::Mxcsr { address, store } => {
                operations.push(format!(
                    "{}({})",
                    mxcsr_hook(store),
                    self.address(va, address)?
                ));
            }
            Effect::Shift { destination, count } if count != 0 => {
                let register = name(destination);
                let whole = usize::from(count / 4);
                let bits = u32::from(count % 4) * 8;
                // In ascending order, each lane still sees the old value of
                // its source and the next higher lane.
                operations.extend((0..4).map(|lane| {
                    let source = lane + whole;
                    let value = if source >= 4 {
                        "0u".to_owned()
                    } else if bits == 0 {
                        format!("{register}[{source}]")
                    } else if source == 3 {
                        format!("{register}[3] >> {bits}")
                    } else {
                        format!(
                            "({register}[{source}] >> {bits}) | ({register}[{}] << {})",
                            source + 1,
                            32 - bits
                        )
                    };
                    format!("{register}[{lane}] = {value}")
                }));
            }
            Effect::Shift { .. } => {}
            Effect::Zero { destination, width } => {
                let register = name(destination);
                operations.extend((0..lanes(width)).map(|lane| format!("{register}[{lane}] = 0u")));
            }
            Effect::ZeroUpper | Effect::ZeroAll => {
                let first = if matches!(effect, Effect::ZeroUpper) {
                    4
                } else {
                    0
                };
                for &register in &self.packed.registers {
                    operations
                        .extend((first..8).map(|lane| format!("packed_{register}[{lane}] = 0u")));
                }
            }
            Effect::Restore {
                destination,
                vex: true,
            } => {
                let destination = name(destination);
                operations.extend((4..8).map(|lane| format!("{destination}[{lane}] = 0u")));
            }
            Effect::Save(_) | Effect::Restore { .. } => {}
        }
        Some((!operations.is_empty()).then(|| operations.join(", ") + ";"))
    }

    fn scalar_load(
        &mut self,
        va: u64,
        address: Address,
        width: ScalarWidth,
        buffer: &str,
    ) -> Option<String> {
        let address = self.address(va, address)?;
        self.loads.insert(width.width().bits());
        Some(match width {
            ScalarWidth::W32 => format!("{buffer}[0] = load_u32({address})"),
            ScalarWidth::W64 => format!(
                "packed_scalar = load_u64({address}), {buffer}[0] = (uint32_t)packed_scalar, {buffer}[1] = (uint32_t)(packed_scalar >> 32)"
            ),
        })
    }

    fn scalar_operand(
        &mut self,
        va: u64,
        source: ScalarLocation,
        width: ScalarWidth,
        operations: &mut Vec<String>,
    ) -> Option<String> {
        match source {
            ScalarLocation::Xmm { register } => Some(name(register)),
            ScalarLocation::Memory { address } => {
                operations.push(self.scalar_load(va, address, width, "packed_rhs")?);
                Some("packed_rhs".to_owned())
            }
        }
    }
    fn vector_memory(
        &mut self,
        va: u64,
        operation: &str,
        memory: Memory,
        buffer: &str,
    ) -> Option<String> {
        let address = self.address(va, memory.address)?;
        let bits = u32::from(memory.width.bytes()) * 8;
        self.vector_hooks.insert((operation == "store", bits));
        let aligned = u32::from(memory.aligned);
        Some(format!(
            "{operation}_v{bits}({address}, {buffer}, {aligned}u)"
        ))
    }
}
