//! Floating-point and vector effects shared by the IR and AST evaluators.

use super::*;

impl Machine {
    pub(super) fn vector_effect(
        &mut self,
        ip: u64,
        operation: &Operation,
    ) -> Result<(), EvalError> {
        match operation {
            Operation::BitsToXmm {
                destination,
                source,
                zero_above_xmm,
            } => {
                if !matches!(source.width(), Width::W32 | Width::W64) {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = u128::from(self.read(*source)?);
                if *zero_above_xmm {
                    self.set_zmm(*destination, [bits, 0, 0, 0]);
                } else {
                    self.set_xmm(*destination, bits);
                }
            }
            Operation::XmmToBits {
                destination,
                source,
            } => {
                let width = destination.width();
                if !matches!(width, Width::W32 | Width::W64) {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = self.read_scalar(*source, u128::from(width.mask()))?;
                self.write(*destination, bits as u64)?;
            }
            Operation::CopyLow64BitsXmm {
                destination,
                source,
                zero_above_xmm,
            } => {
                let mask = u128::from(u64::MAX);
                let bits = self.xmm(*source) & mask;
                let known = self.xmm_initialized[*source as usize] | !mask;
                self.xmm[*destination as usize] = bits;
                self.xmm_initialized[*destination as usize] = known;
                if *zero_above_xmm {
                    self.set_ymm_upper(*destination, 0, u128::MAX);
                    self.clear_zmm_upper(*destination);
                }
            }
            Operation::ScalarMove {
                destination,
                source,
                width,
            } => {
                let width = width.width();
                let mask = u128::from(width.mask());
                match (*destination, *source) {
                    (
                        ScalarLocation::Xmm {
                            register: destination,
                        },
                        ScalarLocation::Xmm { register: source },
                    ) => {
                        let bits = self.read_scalar(source, mask)?;
                        self.write_scalar(destination, mask, bits);
                    }
                    (ScalarLocation::Xmm { register }, ScalarLocation::Memory { address }) => {
                        let bits = self.read(Location::Memory { address, width })?;
                        self.set_xmm(register, u128::from(bits));
                    }
                    (ScalarLocation::Memory { address }, ScalarLocation::Xmm { register }) => {
                        let bits = self.read_scalar(register, mask)? as u64;
                        self.write(Location::Memory { address, width }, bits)?;
                    }
                    _ => return Err(EvalError::InvalidOperand),
                }
            }
            Operation::MergeAvxScalar {
                destination,
                merge,
                source,
                width,
            } => {
                let mask = u128::from(width.width().mask());
                self.write_avx_scalar(
                    *destination,
                    *merge,
                    mask,
                    self.xmm(*source),
                    self.xmm_initialized[*source as usize],
                );
            }
            Operation::LoadAvxScalar {
                destination,
                address,
                width,
            } => {
                let bits = self.read(Location::Memory {
                    address: *address,
                    width: width.width(),
                })?;
                self.write_vex_ymm(*destination, [u128::from(bits), 0]);
            }
            Operation::ScalarArithmetic {
                destination,
                source,
                width,
                operator,
            }
            | Operation::AvxScalarArithmetic {
                destination,
                source,
                width,
                operator,
                ..
            } => {
                let merge = match *operation {
                    Operation::AvxScalarArithmetic { left, .. } => Some(left),
                    _ => None,
                };
                let scalar_width = *width;
                let width = width.width();
                let mask = u128::from(width.mask());
                let left = self.read_scalar(merge.unwrap_or(*destination), mask)? as u64;
                let right = self.read_scalar_source(*source, width)?;
                let result = scalar::arithmetic(*operator, scalar_width, left, right, self.mxcsr);
                self.finish_scalar_result(ip, *destination, merge, mask, result)?;
            }
            Operation::ScalarSqrt {
                destination,
                source,
                width,
            }
            | Operation::AvxScalarSqrt {
                destination,
                source,
                width,
                ..
            } => {
                let merge = match *operation {
                    Operation::AvxScalarSqrt { merge, .. } => Some(merge),
                    _ => None,
                };
                let bits = self.read_scalar_source(*source, width.width())?;
                let result = scalar::square_root(*width, bits, self.mxcsr);
                self.finish_scalar_result(
                    ip,
                    *destination,
                    merge,
                    u128::from(width.width().mask()),
                    result,
                )?;
            }
            Operation::ScalarCompare {
                left,
                right,
                width,
                mode,
            } => {
                let machine_width = width.width();
                let lhs = self
                    .read_scalar_source(ScalarLocation::Xmm { register: *left }, machine_width)?;
                let rhs = self.read_scalar_source(*right, machine_width)?;
                let (relation, exceptions) = scalar::compare(*mode, *width, lhs, rhs, self.mxcsr);
                self.raise_mxcsr(ip, exceptions)?;
                let unordered = relation.is_none();
                self.flags = Flags {
                    carry: Some(unordered || relation == Some(Ordering::Less)),
                    parity: Some(unordered),
                    zero: Some(unordered || relation == Some(Ordering::Equal)),
                    auxiliary: Some(false),
                    sign: Some(false),
                    overflow: Some(false),
                };
            }
            Operation::AvxPackedArithmetic {
                destination,
                source,
                width,
                element_width,
                ..
            }
            | Operation::AvxPackedSqrt {
                destination,
                source,
                width,
                element_width,
            } => {
                let left = match *operation {
                    Operation::AvxPackedArithmetic { left, operator, .. } => Some((
                        operator,
                        self.read_packed_value(
                            PackedLocation::Register { register: left },
                            *width,
                        )?,
                    )),
                    _ => None,
                };
                let right = self.read_packed_value(*source, *width)?;
                let (result, exceptions) =
                    scalar::packed(*width, *element_width, left, right, self.mxcsr);
                self.raise_mxcsr(ip, exceptions)?;
                self.write_vex_ymm(*destination, unpack_ymm(result));
            }
            Operation::FusedMultiplyAdd {
                destination,
                second,
                third,
                order,
                operator,
                element_width,
                vector_width,
            } => {
                if let Some(width) = vector_width {
                    let inputs = [
                        self.read_packed_value(
                            PackedLocation::Register {
                                register: *destination,
                            },
                            *width,
                        )?,
                        self.read_packed_value(
                            PackedLocation::Register { register: *second },
                            *width,
                        )?,
                        self.read_packed_value(*third, *width)?,
                    ];
                    let (bits, exceptions) = scalar::packed_fused(
                        *width,
                        *element_width,
                        *operator,
                        *order,
                        inputs,
                        self.mxcsr,
                    );
                    self.raise_mxcsr(ip, exceptions)?;
                    self.write_vex_ymm(*destination, unpack_ymm(bits));
                } else {
                    if matches!(
                        operator,
                        FmaOperator::MultiplyAddSubtract | FmaOperator::MultiplySubtractAdd
                    ) {
                        return Err(EvalError::InvalidOperand);
                    }
                    let width = element_width.width();
                    let mask = u128::from(width.mask());
                    let inputs = [
                        self.read_scalar(*destination, mask)? as u64,
                        self.read_scalar(*second, mask)? as u64,
                        self.read_scalar_source(third.scalar(), width)?,
                    ];
                    let result =
                        scalar::fused(*element_width, *operator, *order, inputs, 0, self.mxcsr);
                    self.finish_scalar_result(ip, *destination, Some(*destination), mask, result)?;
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
                    && (*lhs != *destination
                        || *vector_width == Some(VectorWidth::W256)
                        || predicate.immediate() > 7)
                {
                    return Err(EvalError::InvalidOperand);
                }
                if let Some(width) = vector_width {
                    if !vex && let PackedLocation::Memory { address } = *rhs {
                        self.packed_address(ip, address, *width, true)?;
                    }
                    let lhs = self
                        .read_packed_value(PackedLocation::Register { register: *lhs }, *width)?;
                    let rhs = self.read_packed_value(*rhs, *width)?;
                    let (bits, exceptions) = scalar::packed_compare_mask(
                        *width,
                        *element_width,
                        *predicate,
                        lhs,
                        rhs,
                        self.mxcsr,
                    );
                    self.raise_mxcsr(ip, exceptions)?;
                    let lanes = unpack_ymm(bits);
                    if *vex {
                        self.write_vex_ymm(*destination, lanes);
                    } else {
                        self.set_xmm(*destination, lanes[0]);
                    }
                } else {
                    let width = element_width.width();
                    let mask = u128::from(width.mask());
                    let left = self.read_scalar(*lhs, mask)? as u64;
                    let right = self.read_scalar_source(rhs.scalar(), width)?;
                    let result =
                        scalar::compare_mask(*predicate, *element_width, left, right, self.mxcsr);
                    self.finish_scalar_result(ip, *destination, vex.then_some(*lhs), mask, result)?;
                }
            }
            Operation::PackedConvert {
                destination,
                source,
                conversion,
                lanes,
                vex,
            } => {
                let (input_bytes, output_bytes) = conversion
                    .byte_widths(*lanes, *vex)
                    .ok_or(EvalError::InvalidOperand)?;
                let input = match input_bytes {
                    8 => self.read_packed_low64(*source)?,
                    16 => {
                        if !vex && let PackedLocation::Memory { address } = *source {
                            self.packed_address(ip, address, VectorWidth::W128, true)?;
                        }
                        self.read_packed_value(*source, VectorWidth::W128)?
                    }
                    32 => self.read_packed_value(*source, VectorWidth::W256)?,
                    _ => return Err(EvalError::InvalidOperand),
                };
                let (bits, exceptions) =
                    scalar::packed_convert(*conversion, output_bytes, input, self.mxcsr);
                self.raise_mxcsr(ip, exceptions)?;
                let result = unpack_ymm(bits);
                if *vex {
                    self.write_vex_ymm(*destination, result);
                } else {
                    self.set_xmm(*destination, result[0]);
                }
            }
            Operation::WidenF16 {
                destination,
                source,
                width,
            } => {
                let input = match width {
                    VectorWidth::W128 => self.read_packed_low64(*source)?,
                    VectorWidth::W256 => self.read_packed_value(*source, VectorWidth::W128)?,
                };
                let (bits, exceptions) = scalar::widen_f16(*width, input, self.mxcsr);
                self.raise_mxcsr(ip, exceptions)?;
                self.write_vex_ymm(*destination, unpack_ymm(bits));
            }
            Operation::NarrowF16 {
                destination,
                source,
                width,
                rounding,
            } => {
                let input =
                    self.read_packed_value(PackedLocation::Register { register: *source }, *width)?;
                let (bits, exceptions) = scalar::narrow_f16(*width, input, *rounding, self.mxcsr);
                match destination {
                    PackedLocation::Register { register } => {
                        self.raise_mxcsr(ip, exceptions)?;
                        self.write_vex_ymm(*register, unpack_ymm(bits));
                    }
                    PackedLocation::Memory { address } => match width {
                        VectorWidth::W128 => {
                            self.store_converted_f16::<8>(ip, *address, bits, exceptions)?
                        }
                        VectorWidth::W256 => {
                            self.store_converted_f16::<16>(ip, *address, bits, exceptions)?
                        }
                    },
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
                if merge.is_some() != (*vex && vector_width.is_none())
                    || (!vex && *vector_width == Some(VectorWidth::W256))
                {
                    return Err(EvalError::InvalidOperand);
                }
                let input = if let Some(width) = vector_width {
                    if !vex && let PackedLocation::Memory { address } = *source {
                        self.packed_address(ip, address, *width, true)?;
                    }
                    self.read_packed_value(*source, *width)?
                } else {
                    let low = match *source {
                        PackedLocation::Register { register } => {
                            (self.read_scalar(register, u128::from(u32::MAX))? as u32).to_le_bytes()
                        }
                        PackedLocation::Memory { address } => {
                            self.read_known_packed::<4>(self.address(address)?)?
                        }
                    };
                    let mut input = [0; YMM_BYTES];
                    input[..4].copy_from_slice(&low);
                    input
                };
                let bits = if self.host_float_estimates {
                    estimate::host(*operation, input, *vector_width, *vex).ok_or(
                        EvalError::HostFloatEstimateUnavailable {
                            va: ip,
                            operation: *operation,
                        },
                    )?
                } else {
                    estimate::portable(*operation, input, *vector_width).map_err(|lane| {
                        EvalError::ApproximateFloatEstimate {
                            va: ip,
                            operation: *operation,
                            lane,
                        }
                    })?
                };
                let value = unpack_ymm(bits);
                if vector_width.is_none() {
                    self.finish_scalar_result(
                        ip,
                        *destination,
                        *merge,
                        u128::from(u32::MAX),
                        (value[0] as u32 as u64, 0),
                    )?;
                } else if *vex {
                    self.write_vex_ymm(*destination, value);
                } else {
                    self.set_xmm(*destination, value[0]);
                }
            }
            Operation::SignedToScalar {
                destination,
                source,
                width,
            } => {
                let input_width = source.width();
                if !matches!(input_width, Width::W32 | Width::W64) {
                    return Err(EvalError::InvalidOperand);
                }
                let value = signed(self.read(*source)?, input_width);
                let (result, exceptions) = scalar::signed_to_scalar(value, *width, self.mxcsr);
                self.raise_mxcsr(ip, exceptions)?;
                self.write_scalar(
                    *destination,
                    u128::from(width.width().mask()),
                    u128::from(result),
                );
            }
            Operation::ScalarToSigned {
                destination,
                source,
                width,
                truncate,
            } => {
                let output_width = destination.part.width();
                if !matches!(output_width, Width::W32 | Width::W64) {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = self.read_scalar_source(*source, width.width())?;
                let (result, exceptions) =
                    scalar::scalar_to_signed(bits, *width, output_width, *truncate, self.mxcsr);
                self.raise_mxcsr(ip, exceptions)?;
                self.write_register(*destination, result)?;
            }
            Operation::UnsignedToScalar {
                destination,
                merge,
                source,
                width,
                rounding,
            } => {
                if !matches!(source.width(), Width::W32 | Width::W64)
                    || (rounding.is_some() && matches!(source, Location::Memory { .. }))
                {
                    return Err(EvalError::InvalidOperand);
                }
                let value = self.read(*source)?;
                let (bits, mut exceptions) =
                    scalar::unsigned_to_scalar(value, *width, *rounding, self.mxcsr);
                if rounding.is_some() {
                    exceptions = 0;
                }
                self.finish_scalar_result(
                    ip,
                    *destination,
                    Some(*merge),
                    u128::from(width.width().mask()),
                    (bits, exceptions),
                )?;
            }
            Operation::ScalarToUnsigned {
                destination,
                source,
                width,
                rounding,
            } => {
                let result_width = destination.part.width();
                if !matches!(result_width, Width::W32 | Width::W64)
                    || (rounding.suppresses_exceptions()
                        && matches!(source, ScalarLocation::Memory { .. }))
                {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = self.read_scalar_source(*source, width.width())?;
                let (result, exceptions) =
                    scalar::scalar_to_unsigned(bits, *width, result_width, *rounding, self.mxcsr);
                if !rounding.suppresses_exceptions() {
                    self.raise_mxcsr(ip, exceptions)?;
                }
                self.write_register(*destination, result)?;
            }
            Operation::IntegerToHalf {
                destination,
                merge,
                source,
                signed,
                rounding,
            } => {
                let width = source.width();
                if !matches!(width, Width::W32 | Width::W64)
                    || rounding.is_some() && !matches!(source, Location::Register { .. })
                {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = self.read(*source)?;
                let (result, exceptions) =
                    scalar::integer_to_half(bits, width, *signed, *rounding, self.mxcsr);
                if rounding.is_none() {
                    self.raise_mxcsr(ip, exceptions)?;
                }
                let mask = u128::from(u16::MAX);
                self.write_avx_scalar(*destination, *merge, mask, u128::from(result), mask);
            }
            Operation::HalfToInteger {
                destination,
                source,
                signed,
                rounding,
            } => {
                let width = destination.part.width();
                let sae = rounding.suppresses_exceptions();
                if !matches!(width, Width::W32 | Width::W64)
                    || sae && !matches!(source, ScalarLocation::Xmm { .. })
                {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = self.read_scalar_source(*source, Width::W16)?;
                let (result, exceptions) =
                    scalar::half_to_integer(bits, width, *signed, *rounding, self.mxcsr);
                if !sae {
                    self.raise_mxcsr(ip, exceptions)?;
                }
                self.write_register(*destination, result)?;
            }
            Operation::ConvertScalar {
                destination,
                source,
                from,
                to,
                merge,
            } => {
                if from == to {
                    return Err(EvalError::InvalidOperand);
                }
                let bits = self.read_scalar_source(*source, from.width())?;
                let result = scalar::convert_scalar(bits, *from, *to, self.mxcsr);
                self.finish_scalar_result(
                    ip,
                    *destination,
                    *merge,
                    u128::from(to.width().mask()),
                    result,
                )?;
            }
            Operation::ZeroXmm { destination } => self.set_xmm(*destination, 0),
            operation @ Operation::EvexFusedMultiplyAdd { .. } => {
                self.fused_evex(ip, operation)?;
            }
            operation @ (Operation::EvexPackedUnsigned { .. }
            | Operation::PackedHalfInteger { .. }) => {
                self.convert_evex_packed(ip, operation)?;
            }
            Operation::MoveMask {
                destination,
                source,
                width,
            } => {
                self.move_mask(*destination, *source, *width)?;
            }
            Operation::CopyXmm {
                destination,
                source,
            } => self.copy_xmm(*destination, *source),
            Operation::PackedDword {
                destination,
                source,
                operator,
            } => self.packed_dword(ip, *destination, *source, *operator)?,
            Operation::ShiftXmmBytesRight { destination, count } => {
                let shift = u32::from(*count) * 8;
                let index = *destination as usize;
                if shift >= u128::BITS {
                    self.set_xmm(*destination, 0);
                } else {
                    self.xmm[index] >>= shift;
                    self.xmm_initialized[index] =
                        (self.xmm_initialized[index] >> shift) | !(u128::MAX >> shift);
                }
            }
            Operation::LoadXmm {
                destination,
                address,
                aligned,
            } => {
                let address = self.packed_address(ip, *address, VectorWidth::W128, *aligned)?;
                self.load_xmm(*destination, address)?;
            }
            Operation::StoreXmm {
                source,
                address,
                aligned,
            } => {
                let address = self.packed_address(ip, *address, VectorWidth::W128, *aligned)?;
                self.store_xmm(address, *source)?;
            }
            Operation::CopyVector {
                destination,
                source,
                width,
            } => {
                self.copy_xmm(*destination, *source);
                let (upper, known) = match width {
                    VectorWidth::W128 => (0, u128::MAX),
                    VectorWidth::W256 => (
                        self.ymm_upper[*source as usize],
                        self.ymm_upper_initialized[*source as usize],
                    ),
                };
                self.set_ymm_upper(*destination, upper, known);
                self.clear_zmm_upper(*destination);
            }
            Operation::LoadVector {
                destination,
                address,
                width,
                aligned,
            } => {
                let address = self.packed_address(ip, *address, *width, *aligned)?;
                match width {
                    VectorWidth::W128 => {
                        self.load_xmm(*destination, address)?;
                        self.set_ymm_upper(*destination, 0, u128::MAX);
                    }
                    VectorWidth::W256 => self.load_ymm(*destination, address)?,
                }
                self.clear_zmm_upper(*destination);
            }
            Operation::StoreVector {
                source,
                address,
                width,
                aligned,
            } => {
                let address = self.packed_address(ip, *address, *width, *aligned)?;
                match width {
                    VectorWidth::W128 => self.store_xmm(address, *source)?,
                    VectorWidth::W256 => self.store_ymm(address, *source)?,
                }
            }
            Operation::ZeroVectorUpper | Operation::ZeroVectors => {
                for register in Xmm::LEGACY {
                    self.set_ymm_upper(register, 0, u128::MAX);
                    self.clear_zmm_upper(register);
                    if matches!(*operation, Operation::ZeroVectors) {
                        self.set_xmm(register, 0);
                    }
                }
            }
            Operation::ZeroVector { destination } => self.write_vex_ymm(*destination, [0; 2]),
            Operation::LoadMxcsr { address } => {
                let value = self.read(Location::Memory {
                    address: *address,
                    width: Width::W32,
                })? as u32;
                self.mxcsr =
                    u16::try_from(value).map_err(|_| EvalError::InvalidMxcsr { va: ip, value })?;
            }
            Operation::StoreMxcsr { address } => {
                self.write(
                    Location::Memory {
                        address: *address,
                        width: Width::W32,
                    },
                    u64::from(self.mxcsr),
                )?;
            }
            _ => return Err(EvalError::Unsupported(ip)),
        }
        Ok(())
    }

    fn packed_dword(
        &mut self,
        ip: u64,
        destination: Xmm,
        source: PackedLocation,
        operator: PackedDwordOperator,
    ) -> Result<(), EvalError> {
        let (right, right_known) = match source {
            PackedLocation::Register { register } => (self.xmm(register), self.xmm_known(register)),
            PackedLocation::Memory { address } => {
                let address = self.packed_address(ip, address, VectorWidth::W128, true)?;
                let (bits, known) = self.read_packed::<XMM_BYTES>(address)?;
                (u128::from_le_bytes(bits), u128::from_le_bytes(known))
            }
        };
        let left = self.xmm(destination);
        let known = self.xmm_known(destination) & right_known;
        let mut result = 0;
        let mut result_known = 0;
        for shift in (0..128).step_by(32) {
            let lhs = (left >> shift) as u32;
            let rhs = (right >> shift) as u32;
            let lane = match operator {
                PackedDwordOperator::AddWrapping => lhs.wrapping_add(rhs),
                PackedDwordOperator::MultiplyLow => lhs.wrapping_mul(rhs),
                PackedDwordOperator::SignedMinimum => (lhs as i32).min(rhs as i32) as u32,
                PackedDwordOperator::SignedMaximum => (lhs as i32).max(rhs as i32) as u32,
            };
            result |= u128::from(lane) << shift;
            if (known >> shift) as u32 == u32::MAX {
                result_known |= u128::from(u32::MAX) << shift;
            }
        }
        self.xmm[destination as usize] = result;
        self.xmm_initialized[destination as usize] = result_known;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_dword_keeps_unrelated_lanes_and_upper_state() {
        let mut machine = Machine::strict();
        let high = [0x0123_u128, 0x4567, 0x89ab];
        let left = 0x7fff_ffff_8000_0000_0000_0007_ffff_ffff;
        let known = !((u32::MAX as u128) << 32);
        machine.set_zmm(Xmm::Xmm0, [left, high[0], high[1], high[2]]);
        machine.xmm_initialized[Xmm::Xmm0 as usize] = known;
        machine.set_xmm(Xmm::Xmm1, 0xffff_ffff_0000_0002_0000_0004_0000_0002);
        let flags = Flags {
            carry: Some(true),
            zero: Some(false),
            ..Flags::default()
        };
        machine.flags = flags;
        let mxcsr = machine.mxcsr();
        machine
            .vector_effect(
                0x1000,
                &Operation::PackedDword {
                    destination: Xmm::Xmm0,
                    source: PackedLocation::Register {
                        register: Xmm::Xmm1,
                    },
                    operator: PackedDwordOperator::MultiplyLow,
                },
            )
            .unwrap();
        assert_eq!(machine.xmm_known(Xmm::Xmm0), known);
        let zmm = machine.zmm(Xmm::Xmm0);
        assert_eq!(zmm[0] & known, 0x8000_0001_0000_0000_0000_0000_ffff_fffe);
        assert_eq!(zmm[1..], high);
        assert_eq!((machine.flags, machine.mxcsr()), (flags, mxcsr));
    }

    #[test]
    fn packed_dword_requires_the_entire_aligned_memory_operand() {
        const BASE: u64 = 0x2000;
        for (pointer, error) in [
            (
                BASE + 1,
                EvalError::MisalignedMemory {
                    va: 0x1000,
                    address: BASE + 1,
                    alignment: 16,
                },
            ),
            (
                BASE,
                EvalError::Memory {
                    access: "read",
                    address: BASE,
                    bytes: 16,
                },
            ),
        ] {
            let mut machine = Machine::strict();
            machine.map_memory(BASE, vec![0; 15], false).unwrap();
            machine.set_register(Gpr::Rcx, pointer);
            machine.set_zmm(Xmm::Xmm0, [1, 2, 3, 4]);
            let instruction = Operation::PackedDword {
                destination: Xmm::Xmm0,
                source: PackedLocation::Memory {
                    address: Address {
                        width: AddressWidth::W64,
                        base: Some(Gpr::Rcx),
                        index: None,
                        scale: 1,
                        displacement: 0,
                    },
                },
                operator: PackedDwordOperator::AddWrapping,
            };
            assert_eq!(machine.vector_effect(0x1000, &instruction), Err(error));
            assert_eq!(machine.zmm(Xmm::Xmm0), [1, 2, 3, 4]);
            assert_eq!(machine.xmm_known(Xmm::Xmm0), u128::MAX);
        }
    }

    #[test]
    fn packed_byte_shift_preserves_unknown_bits_and_zero_fills() {
        let mut machine = Machine::strict();
        machine.set_zmm(
            Xmm::Xmm0,
            [0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100, 2, 3, 4],
        );
        let known = u128::MAX >> 32;
        machine.xmm_initialized[Xmm::Xmm0 as usize] = known;
        let shift = |count| Operation::ShiftXmmBytesRight {
            destination: Xmm::Xmm0,
            count,
        };
        machine.vector_effect(0x1000, &shift(0)).unwrap();
        assert_eq!(machine.xmm_known(Xmm::Xmm0), known);
        machine.vector_effect(0x1000, &shift(4)).unwrap();
        assert_eq!(
            machine.zmm(Xmm::Xmm0),
            [0x0000_0000_0f0e_0d0c_0b0a_0908_0706_0504, 2, 3, 4]
        );
        assert_eq!(
            machine.xmm_known(Xmm::Xmm0),
            (known >> 32) | !(u128::MAX >> 32)
        );
        machine.vector_effect(0x1000, &shift(255)).unwrap();
        assert_eq!(machine.zmm(Xmm::Xmm0), [0, 2, 3, 4]);
        assert_eq!(machine.xmm_known(Xmm::Xmm0), u128::MAX);
    }
}
