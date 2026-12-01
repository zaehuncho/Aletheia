use super::*;

#[derive(Clone, Copy)]
enum LaneConversion {
    Unsigned(PackedUnsignedConversion),
    Half(PackedHalfConversion),
}

enum LaneSource {
    Register(Xmm),
    Memory(u64),
    Broadcast(u64),
}

impl LaneSource {
    fn read(&self, machine: &Machine, width: Width, lane: u8) -> Result<u64, EvalError> {
        match *self {
            Self::Register(register) => machine.read_evex_register_lane(register, width, lane),
            Self::Memory(base) => {
                let bytes = u64::from(width.bits() / 8);
                let address =
                    base.checked_add(u64::from(lane) * bytes)
                        .ok_or(EvalError::Memory {
                            access: "read",
                            address: base,
                            bytes: bytes as usize,
                        })?;
                machine.read_evex_memory_lane(address, width)
            }
            Self::Broadcast(bits) => Ok(bits),
        }
    }
}

impl LaneConversion {
    fn widths(self) -> (Width, Width) {
        match self {
            Self::Unsigned(
                PackedUnsignedConversion::ToFloat { input, output, .. }
                | PackedUnsignedConversion::ToUnsigned { input, output, .. },
            ) => (input.width(), output.width()),
            Self::Half(conversion) => conversion.widths(),
        }
    }

    fn suppresses_exceptions(self) -> bool {
        match self {
            Self::Unsigned(PackedUnsignedConversion::ToFloat { rounding, .. }) => {
                rounding.is_some()
            }
            Self::Unsigned(PackedUnsignedConversion::ToUnsigned { rounding, .. }) => {
                rounding.suppresses_exceptions()
            }
            Self::Half(conversion) => conversion.suppresses_exceptions(),
        }
    }

    fn evaluate(self, bits: u64, mxcsr: u16) -> (u64, u16) {
        match self {
            Self::Unsigned(PackedUnsignedConversion::ToFloat {
                output, rounding, ..
            }) => scalar::unsigned_to_scalar(bits, output, rounding, mxcsr),
            Self::Unsigned(PackedUnsignedConversion::ToUnsigned {
                input,
                output,
                rounding,
            }) => scalar::scalar_to_unsigned(bits, input, output.width(), rounding, mxcsr),
            Self::Half(PackedHalfConversion::ToHalf {
                integer_width,
                signed,
                rounding,
            }) => scalar::integer_to_half(bits, integer_width, signed, rounding, mxcsr),
            Self::Half(PackedHalfConversion::ToInteger {
                integer_width,
                signed,
                rounding,
            }) => scalar::half_to_integer(bits, integer_width, signed, rounding, mxcsr),
        }
    }
}

impl Machine {
    pub(super) fn write_zmm(&mut self, register: Xmm, bits: [u128; 4], known: [u128; 4]) {
        let index = register as usize;
        self.xmm[index] = bits[0];
        self.xmm_initialized[index] = known[0];
        self.set_ymm_upper(register, bits[1], known[1]);
        self.zmm_upper[index] = [bits[2], bits[3]];
        self.zmm_upper_initialized[index] = [known[2], known[3]];
    }

    fn zmm_known(&self, register: Xmm) -> [u128; 4] {
        let index = register as usize;
        let [high, top] = self.zmm_upper_initialized[index];
        [
            self.xmm_initialized[index],
            self.ymm_upper_initialized[index],
            high,
            top,
        ]
    }

    fn read_mask(&self, register: MaskRegister) -> Result<u64, EvalError> {
        if self.strict && !self.mask_initialized[register as usize] {
            return Err(EvalError::UninitializedMask(register));
        }
        Ok(self.mask(register))
    }

    fn active_evex_lanes(&self, mask: Option<VectorMask>, lanes: u8) -> Result<u64, EvalError> {
        let active = match mask {
            None => u64::MAX,
            Some(VectorMask {
                register: MaskRegister::K0,
                ..
            }) => return Err(EvalError::InvalidOperand),
            Some(mask) => self.read_mask(mask.register)?,
        };
        Ok(active & ((1 << lanes) - 1))
    }

    fn prepare_evex_source(
        &self,
        source: PackedLocation,
        width: Width,
        active: u64,
        broadcast: bool,
    ) -> Result<Option<LaneSource>, EvalError> {
        if active == 0 {
            return Ok(None);
        }
        let source = match source {
            PackedLocation::Register { register } => LaneSource::Register(register),
            PackedLocation::Memory { address } => {
                let base = self.address(address)?;
                if broadcast {
                    LaneSource::Broadcast(self.read_evex_memory_lane(base, width)?)
                } else {
                    LaneSource::Memory(base)
                }
            }
        };
        Ok(Some(source))
    }

    pub(super) fn move_mask(
        &mut self,
        destination: MaskLocation,
        source: MaskLocation,
        width: Width,
    ) -> Result<(), EvalError> {
        let gpr_view = if width == Width::W64 {
            RegisterPart::Full64
        } else {
            RegisterPart::Low32
        };
        let bits = match (destination, source) {
            (_, MaskLocation::Register { register }) => self.read_mask(register)?,
            (MaskLocation::Register { .. }, MaskLocation::Gpr { register })
                if register.part == gpr_view =>
            {
                let part = match width {
                    Width::W8 => RegisterPart::Low8,
                    Width::W16 => RegisterPart::Low16,
                    Width::W32 | Width::W64 => gpr_view,
                };
                self.read_register(Register { part, ..register })?
            }
            (MaskLocation::Register { .. }, MaskLocation::Memory { address }) => {
                let address = self.address(address)?;
                let mut bytes = [0; 8];
                match width {
                    Width::W8 => bytes[..1].copy_from_slice(&self.read_known_packed::<1>(address)?),
                    Width::W16 => {
                        bytes[..2].copy_from_slice(&self.read_known_packed::<2>(address)?)
                    }
                    Width::W32 => {
                        bytes[..4].copy_from_slice(&self.read_known_packed::<4>(address)?)
                    }
                    Width::W64 => bytes = self.read_known_packed::<8>(address)?,
                }
                u64::from_le_bytes(bytes)
            }
            _ => return Err(EvalError::InvalidOperand),
        } & width.mask();

        match destination {
            MaskLocation::Register { register } => self.set_mask(register, bits),
            MaskLocation::Gpr { register } if register.part == gpr_view => {
                self.write_register(register, bits)?;
            }
            MaskLocation::Memory { address } => {
                let address = self.address(address)?;
                match width {
                    Width::W8 => self.write_packed(address, [bits as u8], [u8::MAX; 1])?,
                    Width::W16 => {
                        self.write_packed(address, (bits as u16).to_le_bytes(), [u8::MAX; 2])?
                    }
                    Width::W32 => {
                        self.write_packed(address, (bits as u32).to_le_bytes(), [u8::MAX; 4])?
                    }
                    Width::W64 => self.write_packed(address, bits.to_le_bytes(), [u8::MAX; 8])?,
                }
            }
            MaskLocation::Gpr { .. } => return Err(EvalError::InvalidOperand),
        }
        Ok(())
    }

    pub(super) fn convert_evex_packed(
        &mut self,
        va: u64,
        operation: &Operation,
    ) -> Result<(), EvalError> {
        let (destination, source, conversion, lanes, mask, broadcast) = match *operation {
            Operation::EvexPackedUnsigned {
                destination,
                source,
                conversion,
                lanes,
                mask,
                broadcast,
            } => (
                destination,
                source,
                LaneConversion::Unsigned(conversion),
                lanes,
                mask,
                broadcast,
            ),
            Operation::PackedHalfInteger {
                destination,
                source,
                conversion,
                lanes,
                mask,
                broadcast,
            } => (
                destination,
                source,
                LaneConversion::Half(conversion),
                lanes,
                mask,
                broadcast,
            ),
            _ => return Err(EvalError::InvalidOperand),
        };
        let (input, output) = conversion.widths();
        let sae = conversion.suppresses_exceptions();
        let vector_bits = u32::from(lanes) * input.bits().max(output.bits());
        if matches!(input, Width::W8)
            || matches!(output, Width::W8)
            || !matches!(vector_bits, 128 | 256 | 512)
            || broadcast && !matches!(source, PackedLocation::Memory { .. })
            || sae && (vector_bits != 512 || !matches!(source, PackedLocation::Register { .. }))
        {
            return Err(EvalError::InvalidOperand);
        }
        let active = self.active_evex_lanes(mask, lanes)?;
        let source = self.prepare_evex_source(source, input, active, broadcast)?;
        let (mut result, mut known) = ([0; 4], [u128::MAX; 4]);
        let mut exceptions = 0;
        let merge = mask
            .filter(|mask| !mask.zeroing)
            .map(|_| (self.zmm(destination), self.zmm_known(destination)));
        for lane in 0..lanes {
            let (chunk, shift, lane_mask) = lane_layout(output, lane);
            if active & (1 << lane) == 0 {
                if let Some((old, old_known)) = merge {
                    result[chunk] |= old[chunk] & lane_mask;
                    known[chunk] &= !lane_mask | (old_known[chunk] & lane_mask);
                }
                continue;
            }
            let bits = source
                .as_ref()
                .ok_or(EvalError::InvalidOperand)?
                .read(self, input, lane)?;
            let (bits, status) = conversion.evaluate(bits, self.mxcsr);
            result[chunk] |= (u128::from(bits) << shift) & lane_mask;
            exceptions |= status;
        }
        if !sae {
            self.raise_mxcsr(va, scalar::packed_exceptions(self.mxcsr, exceptions))?;
        }
        self.write_zmm(destination, result, known);
        Ok(())
    }

    pub(super) fn fused_evex(&mut self, va: u64, operation: &Operation) -> Result<(), EvalError> {
        let Operation::EvexFusedMultiplyAdd {
            destination,
            second,
            third,
            order,
            operator,
            element_width,
            lanes,
            mask,
            broadcast,
            rounding,
        } = *operation
        else {
            return Err(EvalError::InvalidOperand);
        };
        let width = element_width.width();
        let vector_bits = u32::from(lanes) * width.bits();
        let scalar = lanes == 1;
        if (scalar
            && (broadcast
                || matches!(
                    operator,
                    FmaOperator::MultiplyAddSubtract | FmaOperator::MultiplySubtractAdd
                )))
            || (!scalar && !matches!(vector_bits, 128 | 256 | 512))
            || (broadcast && !matches!(third, PackedLocation::Memory { .. }))
            || (rounding.is_some()
                && ((!scalar && vector_bits != 512)
                    || !matches!(third, PackedLocation::Register { .. })))
        {
            return Err(EvalError::InvalidOperand);
        }
        let active = self.active_evex_lanes(mask, lanes)?;
        let third = self.prepare_evex_source(third, width, active, broadcast)?;
        let old = self.zmm(destination);
        let old_known = self.zmm_known(destination);
        let (mut result, mut known) = ([0; 4], [u128::MAX; 4]);
        if scalar {
            let low = u128::from(width.mask());
            result[0] = old[0] & !low;
            known[0] = old_known[0] | low;
        }
        let rounding_mxcsr = rounding.map_or(self.mxcsr, |rounding| {
            scalar::mxcsr_with_sae(self.mxcsr, rounding)
        });
        let merge = mask.is_some_and(|mask| !mask.zeroing);
        let mut exceptions = 0;
        for lane in 0..lanes {
            let (chunk, shift, lane_mask) = lane_layout(width, lane);
            if active & (1 << lane) == 0 {
                if merge {
                    result[chunk] |= old[chunk] & lane_mask;
                    known[chunk] &= !lane_mask | (old_known[chunk] & lane_mask);
                }
                continue;
            }
            let inputs = [
                self.read_evex_register_lane(destination, width, lane)?,
                self.read_evex_register_lane(second, width, lane)?,
                third
                    .as_ref()
                    .ok_or(EvalError::InvalidOperand)?
                    .read(self, width, lane)?,
            ];
            let (bits, status) = scalar::fused(
                element_width,
                operator,
                order,
                inputs,
                usize::from(lane),
                rounding_mxcsr,
            );
            result[chunk] |= (u128::from(bits) << shift) & lane_mask;
            exceptions |= status;
        }
        if rounding.is_none() {
            self.raise_mxcsr(va, scalar::packed_exceptions(self.mxcsr, exceptions))?;
        }
        self.write_zmm(destination, result, known);
        Ok(())
    }

    fn read_evex_register_lane(
        &self,
        register: Xmm,
        width: Width,
        lane: u8,
    ) -> Result<u64, EvalError> {
        let (chunk, shift, mask) = lane_layout(width, lane);
        if self.strict && self.zmm_known(register)[chunk] & mask != mask {
            return Err(EvalError::UninitializedVectorLane { register, lane });
        }
        Ok(((self.zmm(register)[chunk] & mask) >> shift) as u64)
    }

    fn read_evex_memory_lane(&self, address: u64, width: Width) -> Result<u64, EvalError> {
        Ok(match width {
            Width::W8 => return Err(EvalError::InvalidOperand),
            Width::W16 => u64::from(u16::from_le_bytes(self.read_known_packed::<2>(address)?)),
            Width::W32 => u64::from(u32::from_le_bytes(self.read_known_packed::<4>(address)?)),
            Width::W64 => u64::from_le_bytes(self.read_known_packed::<8>(address)?),
        })
    }
}

fn lane_layout(width: Width, lane: u8) -> (usize, u32, u128) {
    let start = u32::from(lane) * width.bits();
    let shift = start % 128;
    (
        (start / 128) as usize,
        shift,
        u128::from(width.mask()) << shift,
    )
}
