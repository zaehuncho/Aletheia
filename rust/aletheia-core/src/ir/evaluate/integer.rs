//! Integer effects shared by the IR and AST evaluators.

use super::*;

impl Machine {
    pub(super) fn integer_effect(
        &mut self,
        ip: u64,
        operation: &Operation,
        cancel: Cancellation<'_>,
    ) -> Result<(), EvalError> {
        match operation {
            Operation::SetDirection { backwards } => self.set_direction_flag(*backwards),
            Operation::RepeatByte { operator } => self.repeat_byte(ip, *operator, cancel)?,
            Operation::Nop
            | Operation::Move { .. }
            | Operation::Address { .. }
            | Operation::Update { .. } => self.apply_setup(operation)?,
            Operation::CarryArithmetic {
                destination,
                operator,
                source,
            } => self.carry_arithmetic(*destination, *operator, *source)?,
            Operation::ConditionalMove {
                destination,
                source,
                condition,
            } => {
                let width = destination.part.width();
                if width == Width::W8 || width != source.width() {
                    return Err(EvalError::InvalidOperand);
                }
                let value = self.read(*source)?;
                if self.flags.test(*condition)? {
                    self.write_register(*destination, value)?;
                } else if width == Width::W32 {
                    let index = destination.parent as usize;
                    self.registers[index] &= u64::from(u32::MAX);
                    self.gpr_known[index] |= !u64::from(u32::MAX);
                }
            }
            Operation::SetCondition {
                destination,
                condition,
            } => {
                if destination.width() != Width::W8 {
                    return Err(EvalError::InvalidOperand);
                }
                let bit = self.flags.test(*condition)?;
                self.write(*destination, u64::from(bit))?;
            }
            Operation::Compare {
                left,
                operator,
                right,
                flags,
            } => self.apply_comparison(*left, *operator, *right, *flags)?,
            Operation::Multiply {
                destination,
                left,
                right,
            } => {
                let width = destination.part.width();
                if width == Width::W8 || width != left.width() || width != right.width() {
                    return Err(EvalError::InvalidOperand);
                }
                let (result, _, flags) =
                    wide_product(width, self.value(*left)?, self.value(*right)?, true);
                self.write_register(*destination, result)?;
                self.flags = flags;
            }
            Operation::WideMultiply { factor, signed } => {
                let width = factor.width();
                let (low, high) = accumulator_halves(width);
                let (product_low, product_high, flags) = wide_product(
                    width,
                    self.read_register(low)?,
                    self.read(*factor)?,
                    *signed,
                );
                self.write_register(low, product_low)?;
                self.write_register(high, product_high)?;
                self.flags = flags;
            }
            Operation::SignExtendDividend { width } => {
                let (low, high) = accumulator_halves(*width);
                let dividend = self.read_register(low)?;
                self.write_register(high, sign_extension_half(*width, dividend))?;
            }
            operation @ (Operation::SignedDivide { divisor }
            | Operation::UnsignedDivide { divisor }) => {
                let width = divisor.width();
                let (low, high) = accumulator_halves(width);
                let divide = if matches!(operation, Operation::SignedDivide { .. }) {
                    signed_division
                } else {
                    unsigned_division
                };
                let (quotient, remainder) = divide(
                    width,
                    self.read_register(low)?,
                    self.read_register(high)?,
                    self.read(*divisor)?,
                    ip,
                )?;
                self.write_register(low, quotient)?;
                self.write_register(high, remainder)?;
                self.flags = Flags::default();
            }
            Operation::Negate { destination } => {
                let original = self.read(*destination)?;
                let result = self.alu(
                    Alu::Subtract,
                    FlagEffects::Arithmetic,
                    destination.width(),
                    0,
                    original,
                )?;
                self.write(*destination, result)?;
            }
            scan @ (Operation::BitScanForward {
                destination,
                source,
            }
            | Operation::BitScanReverse {
                destination,
                source,
            }) => {
                let width = destination.part.width();
                if width == Width::W8 || source.width() != width {
                    return Err(EvalError::InvalidOperand);
                }
                let value = self.read(*source)?;
                if value == 0 {
                    // On zero, AMD can preserve the entire old register.
                    // Across hosts no bits of a 32- or 64-bit destination
                    // are guaranteed. A 16-bit form cannot write above AX.
                    let undefined = if width == Width::W16 {
                        width.mask()
                    } else {
                        u64::MAX
                    };
                    self.gpr_known[destination.parent as usize] &= !undefined;
                } else {
                    let index = if matches!(scan, Operation::BitScanReverse { .. }) {
                        u64::BITS - 1 - value.leading_zeros()
                    } else {
                        value.trailing_zeros()
                    };
                    self.write_register(*destination, u64::from(index))?;
                }
                self.flags = Flags {
                    zero: Some(value == 0),
                    ..Flags::default()
                };
            }
            operation @ (Operation::BitTest {
                base: destination,
                bit,
            }
            | Operation::BitComplement { destination, bit }
            | Operation::BitReset { destination, bit }
            | Operation::BitSet { destination, bit }) => {
                let width = destination.part.width();
                let tests_bit = matches!(operation, Operation::BitTest { .. });
                let sets_bit = matches!(operation, Operation::BitSet { .. });
                if width == Width::W8
                    || ((tests_bit || sets_bit)
                        && matches!(
                            bit,
                            Value::Read {
                                location: Location::Memory { .. }
                            }
                        ))
                    || (bit.width() != width
                        && !matches!(
                            bit,
                            Value::Immediate {
                                width: Width::W8,
                                ..
                            }
                        ))
                {
                    return Err(EvalError::InvalidOperand);
                }
                let mask = 1 << (self.value(*bit)? % u64::from(width.bits()));
                let original = self.read(Location::Register {
                    register: *destination,
                })?;
                if !tests_bit {
                    let result = match operation {
                        Operation::BitReset { .. } => original & !mask,
                        Operation::BitSet { .. } => original | mask,
                        _ => original ^ mask,
                    };
                    self.write_register(*destination, result)?;
                }
                self.flags = Flags {
                    carry: Some(original & mask != 0),
                    // Intel preserves ZF for BT and BTS. AMD documents it as undefined.
                    zero: if tests_bit || sets_bit {
                        None
                    } else {
                        self.flags.zero
                    },
                    ..Flags::default()
                };
            }
            Operation::BitNot {
                destination,
                operator,
            } => {
                let operand = self.read(Location::Register {
                    register: *destination,
                })?;
                let result = operator
                    .apply(destination.part.width(), operand)
                    .ok_or(EvalError::InvalidOperand)?;
                self.write_register(*destination, result)?;
            }
            Operation::Shift {
                destination,
                operator,
                count,
            } => {
                let width = destination.width();
                let bits = width.bits();
                let count = match *count {
                    ShiftCount::Immediate(count) => {
                        if !ShiftCount::valid_immediate(count, *destination, *operator) {
                            return Err(EvalError::InvalidOperand);
                        }
                        u32::from(count)
                    }
                    ShiftCount::Cl => {
                        let cl = self.read_register(ShiftCount::REGISTER)?;
                        (cl & u64::from(ShiftCount::mask(width))) as u32
                    }
                };
                let original = self.read(*destination)?;
                // A zero count keeps every flag but still requires a write.
                // For a 32-bit register it also clears bits 63:32.
                if count == 0 {
                    self.write(*destination, original)?;
                    return Ok(());
                }
                let sign = 1 << (bits - 1);
                if operator.rotates() {
                    let turn = count % bits;
                    let left = if *operator == Shift::RotateLeft {
                        turn
                    } else {
                        (bits - turn) % bits
                    };
                    let result = if left == 0 {
                        original
                    } else {
                        ((original << left) | (original >> (bits - left))) & width.mask()
                    };
                    let high = result & sign != 0;
                    let (carry, overflow) = if *operator == Shift::RotateLeft {
                        let carry = result & 1 != 0;
                        (carry, high ^ carry)
                    } else {
                        (high, high ^ (result & (sign >> 1) != 0))
                    };
                    self.write(*destination, result)?;
                    self.flags.carry = Some(carry);
                    self.flags.overflow = (count == 1).then_some(overflow);
                    return Ok(());
                }
                // Only 8- and 16-bit operands can reach `count >= bits`.
                let (result, carry, overflow) = if count >= bits {
                    let result = match operator {
                        Shift::RightArithmetic if original & sign != 0 => width.mask(),
                        _ => 0,
                    };
                    (result, None, false)
                } else {
                    match operator {
                        Shift::Left => {
                            let result = (original << count) & width.mask();
                            let carry = (original >> (bits - count)) & 1 != 0;
                            (result, Some(carry), (result & sign != 0) ^ carry)
                        }
                        Shift::RightLogical => (
                            original >> count,
                            Some((original >> (count - 1)) & 1 != 0),
                            original & sign != 0,
                        ),
                        _ => (
                            ((signed(original, width) >> count) as u64) & width.mask(),
                            Some((original >> (count - 1)) & 1 != 0),
                            false,
                        ),
                    }
                };
                self.write(*destination, result)?;
                self.flags = Flags {
                    carry,
                    overflow: (count == 1).then_some(overflow),
                    zero: Some(result == 0),
                    sign: Some(result & sign != 0),
                    parity: Some((result as u8).count_ones().is_multiple_of(2)),
                    auxiliary: None,
                };
            }
            Operation::FlaglessShift {
                destination,
                source,
                operator,
                count,
            } => {
                if !operator.valid_flagless(*destination, *source, *count) {
                    return Err(EvalError::InvalidOperand);
                }
                let width = destination.part.width();
                let count = self.read_register(*count)? & u64::from(ShiftCount::mask(width));
                let source = self.read(*source)?;
                let result = match operator {
                    Shift::Left => source << count,
                    Shift::RightLogical => source >> count,
                    Shift::RightArithmetic => (signed(source, width) >> count) as u64,
                    Shift::RotateLeft | Shift::RotateRight => {
                        return Err(EvalError::InvalidOperand);
                    }
                };
                self.write_register(*destination, result)?;
            }
            Operation::FlaglessRotateRight {
                destination,
                source,
                count,
            } => {
                if !ShiftCount::valid_rotate_right_immediate(*destination, *source, *count) {
                    return Err(EvalError::InvalidOperand);
                }
                let input = self.read(*source)?;
                let count = u32::from(*count);
                let result = if destination.part == RegisterPart::Low32 {
                    u64::from((input as u32).rotate_right(count))
                } else {
                    input.rotate_right(count)
                };
                self.write_register(*destination, result)?;
            }
            Operation::DoubleShift {
                destination,
                source,
                direction,
                count,
            } => {
                if !count.valid_double_shift(*destination, *source) {
                    return Err(EvalError::InvalidOperand);
                }
                let width = destination.width();
                let bits = width.bits();
                let count = match count {
                    ShiftCount::Immediate(count) => u32::from(*count),
                    ShiftCount::Cl => {
                        (self.read_register(ShiftCount::REGISTER)?
                            & u64::from(ShiftCount::mask(width))) as u32
                    }
                };
                if count > bits {
                    return Err(EvalError::Unsupported(ip));
                }
                if let Location::Memory { address, width } = *destination {
                    // SHLD and SHRD access a memory destination as a write,
                    // even on a masked-zero count or an unmapped page.
                    self.region(self.address(address)?, (width.bits() / 8) as usize, true)?;
                }
                let original = self.read(*destination)?;
                if count == 0 {
                    self.write(*destination, original)?;
                    return Ok(());
                }
                let source = self.read_register(*source)?;
                let (result, carry) = match direction {
                    DoubleShiftDirection::Left => (
                        (original << count) | (source >> (bits - count)),
                        original >> (bits - count) & 1 != 0,
                    ),
                    DoubleShiftDirection::Right => (
                        (original >> count) | (source << (bits - count)),
                        original >> (count - 1) & 1 != 0,
                    ),
                };
                let result = result & width.mask();
                let sign = 1u64 << (bits - 1);
                self.write(*destination, result)?;
                self.flags = Flags {
                    carry: Some(carry),
                    overflow: (count == 1).then_some((original ^ result) & sign != 0),
                    zero: Some(result == 0),
                    sign: Some(result & sign != 0),
                    parity: Some((result as u8).count_ones().is_multiple_of(2)),
                    auxiliary: None,
                };
            }
            Operation::CarryRotate {
                destination,
                direction,
                count,
            } => {
                let width = destination.width();
                let bits = width.bits();
                let mask = ShiftCount::mask(width);
                let masked_count = match *count {
                    ShiftCount::Immediate(count) if count <= mask => count,
                    ShiftCount::Immediate(_) => return Err(EvalError::InvalidOperand),
                    ShiftCount::Cl => (self.read_register(ShiftCount::REGISTER)? as u8) & mask,
                };
                let distance = u32::from(ShiftCount::carry_rotation_distance(width, masked_count));
                if let Location::Memory { address, width } = *destination {
                    self.region(self.address(address)?, (width.bits() / 8) as usize, true)?;
                }
                let original = self.read(*destination)?;
                if distance == 0 {
                    self.write(*destination, original)?;
                    if masked_count != 0 {
                        self.flags.overflow = None;
                    }
                    return Ok(());
                }
                let carry = self.flags.test(Condition::Below)?;
                let ring = u128::from(original) | (u128::from(carry) << bits);
                let complement = bits + 1 - distance;
                let rotated = match direction {
                    CarryRotateDirection::Left => (ring << distance) | (ring >> complement),
                    CarryRotateDirection::Right => (ring >> distance) | (ring << complement),
                };
                let result = rotated as u64 & width.mask();
                let carry = (rotated >> bits) & 1 != 0;
                let sign = result >> (bits - 1) != 0;
                self.write(*destination, result)?;
                self.flags.carry = Some(carry);
                self.flags.overflow = (masked_count == 1).then(|| match direction {
                    CarryRotateDirection::Left => sign ^ carry,
                    CarryRotateDirection::Right => sign ^ (result >> (bits - 2) & 1 != 0),
                });
            }
            Operation::CarryControl { control } => {
                self.flags.carry = match control {
                    CarryControl::Clear => Some(false),
                    CarryControl::Set => Some(true),
                    CarryControl::Complement => self.flags.carry.map(|carry| !carry),
                };
            }
            Operation::Push { source } => self.push_register(*source)?,
            Operation::Pop { destination } => self.pop_register(*destination)?,
            _ => return Err(EvalError::Unsupported(ip)),
        }
        Ok(())
    }

    fn repeat_byte(
        &mut self,
        ip: u64,
        operator: RepeatByteOperator,
        cancel: Cancellation<'_>,
    ) -> Result<(), EvalError> {
        let count_register = RepeatByteOperator::COUNT;
        let destination = RepeatByteOperator::DESTINATION;

        let mut count = self.read_register(count_register)?;
        if count == 0 {
            return Ok(());
        }
        let backwards = self
            .direction_flag()
            .ok_or(EvalError::UnknownDirection(ip))?;
        let stride = if backwards { u64::MAX } else { 1 };
        let source = operator.source();
        let mut read = self.read_register(source)?;
        let mut write = self.read_register(destination)?;
        while count != 0 {
            cancel.check().map_err(|_| EvalError::Cancelled)?;
            if self.repeated_bytes == MAX_REPEATED_BYTES {
                return Err(EvalError::RepeatBudget(ip));
            }
            let byte = if operator == RepeatByteOperator::Copy {
                self.read_memory(read, Width::W8)?
            } else {
                read
            };
            self.write_memory(write, Width::W8, byte)?;
            // Commit the register changes only after this byte succeeds.
            count -= 1;
            write = write.wrapping_add(stride);
            self.write_register(count_register, count)?;
            self.write_register(destination, write)?;
            if operator == RepeatByteOperator::Copy {
                read = read.wrapping_add(stride);
                self.write_register(source, read)?;
            }
            self.repeated_bytes += 1;
        }
        Ok(())
    }
    fn carry_arithmetic(
        &mut self,
        destination: Location,
        operator: CarryOp,
        source: Value,
    ) -> Result<(), EvalError> {
        let width = destination.width();
        if width != source.width()
            || matches!(destination, Location::Memory { .. })
                && matches!(
                    source,
                    Value::Read {
                        location: Location::Memory { .. }
                    }
                )
        {
            return Err(EvalError::InvalidOperand);
        }
        let (left, right) = if operator.operands_cancel(destination, source) {
            (0, 0)
        } else {
            (self.read(destination)?, self.value(source)?)
        };
        let carry = i128::from(self.flags.test(Condition::Below)?);
        let apply = |left, right| match operator {
            CarryOp::Add => left + right + carry,
            CarryOp::Subtract => left - right - carry,
        };
        let wide = apply(i128::from(left), i128::from(right));
        let signed_result = apply(
            i128::from(signed(left, width)),
            i128::from(signed(right, width)),
        );
        let signed_limit = 1_i128 << (width.bits() - 1);
        let result = wide as u64 & width.mask();
        self.write(destination, result)?;
        self.flags = Flags {
            carry: Some(!(0..=i128::from(width.mask())).contains(&wide)),
            parity: Some((result as u8).count_ones().is_multiple_of(2)),
            auxiliary: Some((left ^ right ^ result) & 0x10 != 0),
            zero: Some(result == 0),
            sign: Some(result & signed_limit as u64 != 0),
            overflow: Some(!(-signed_limit..signed_limit).contains(&signed_result)),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carry_rotate_matches_bit_steps_and_preserves_unrelated_flags() {
        let old = 0x8c65_4321_fedc_ba98;
        for part in [
            RegisterPart::Low8,
            RegisterPart::Low16,
            RegisterPart::Low32,
            RegisterPart::Full64,
        ] {
            let width = part.width();
            let bits = width.bits();
            let destination = Location::Register {
                register: Register {
                    parent: Gpr::Rax,
                    part,
                },
            };
            for direction in [CarryRotateDirection::Left, CarryRotateDirection::Right] {
                for original_carry in [false, true] {
                    let flags = Flags {
                        carry: Some(original_carry),
                        overflow: Some(true),
                        zero: Some(false),
                        sign: Some(true),
                        parity: Some(false),
                        auxiliary: None,
                    };
                    for raw in 0..=255_u64 {
                        let mut machine = Machine::strict();
                        machine.flags = flags;
                        machine.set_register(Gpr::Rax, old);
                        machine.set_register(Gpr::Rcx, 0xff00 | raw);
                        let operation = Operation::CarryRotate {
                            destination,
                            direction,
                            count: ShiftCount::Cl,
                        };
                        machine
                            .integer_effect(0x1000, &operation, Cancellation::NEVER)
                            .unwrap();

                        let masked = raw & u64::from(ShiftCount::mask(width));
                        let mut value = old & width.mask();
                        let mut carry = original_carry;
                        for _ in 0..masked % u64::from(bits + 1) {
                            (value, carry) = match direction {
                                CarryRotateDirection::Left => (
                                    (value << 1 | u64::from(carry)) & width.mask(),
                                    value >> (bits - 1) != 0,
                                ),
                                CarryRotateDirection::Right => (
                                    value >> 1 | (u64::from(carry) << (bits - 1)),
                                    value & 1 != 0,
                                ),
                            };
                        }
                        let upper = if bits < 32 { old & !width.mask() } else { 0 };
                        let overflow = match (masked, direction) {
                            (0, _) => flags.overflow,
                            (1, CarryRotateDirection::Left) => {
                                Some((value >> (bits - 1) != 0) ^ carry)
                            }
                            (1, CarryRotateDirection::Right) => {
                                Some(((old & width.mask()) >> (bits - 1) != 0) ^ original_carry)
                            }
                            _ => None,
                        };
                        assert_eq!(machine.known_register(Gpr::Rax).unwrap(), upper | value);
                        assert_eq!(
                            machine.flags,
                            Flags {
                                carry: Some(carry),
                                overflow,
                                ..flags
                            }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn carry_rotate_zero_distance_checks_write_access_without_reading_cf() {
        let destination = Location::Memory {
            address: Address {
                width: AddressWidth::W64,
                base: None,
                index: None,
                scale: 1,
                displacement: 0x6000,
            },
            width: Width::W8,
        };
        let operation = Operation::CarryRotate {
            destination,
            direction: CarryRotateDirection::Right,
            count: ShiftCount::Immediate(9),
        };
        let mut machine = Machine::strict();
        assert_eq!(
            machine.integer_effect(0x1000, &operation, Cancellation::NEVER),
            Err(EvalError::Memory {
                access: "write",
                address: 0x6000,
                bytes: 1
            }),
        );
        machine.map_memory(0x6000, vec![0xa5], true).unwrap();
        machine.flags.overflow = Some(true);
        machine
            .integer_effect(0x1000, &operation, Cancellation::NEVER)
            .unwrap();
        assert_eq!(machine.read(destination).unwrap(), 0xa5);
        assert_eq!(machine.flags.carry, None);
        assert_eq!(machine.flags.overflow, None);
        for (control, carry) in [
            (CarryControl::Set, true),
            (CarryControl::Complement, false),
            (CarryControl::Complement, true),
            (CarryControl::Clear, false),
        ] {
            machine
                .integer_effect(
                    0x1000,
                    &Operation::CarryControl { control },
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(machine.flags.carry, Some(carry));
        }
    }

    #[test]
    fn double_shift_matches_wide_bit_composition_and_defined_flags() {
        let flags = Flags {
            carry: Some(true),
            overflow: Some(false),
            zero: Some(true),
            sign: None,
            parity: Some(false),
            auxiliary: Some(true),
        };
        let old = 0x8c65_4321_fedc_ba98;
        let input = 0x8765_a550_0055_d6e0;
        for part in [
            RegisterPart::Low16,
            RegisterPart::Low32,
            RegisterPart::Full64,
        ] {
            let width = part.width();
            let bits = width.bits();
            let destination = Location::Register {
                register: Register {
                    parent: Gpr::Rax,
                    part,
                },
            };
            let source = Register {
                parent: Gpr::Rdx,
                part,
            };
            for direction in [DoubleShiftDirection::Left, DoubleShiftDirection::Right] {
                for raw in 0..=255 {
                    let mut machine = Machine::strict();
                    machine.flags = flags;
                    machine.set_register(Gpr::Rax, old);
                    machine.set_register(Gpr::Rdx, input);
                    machine.set_register(Gpr::Rcx, 0xdeca_f000 | raw);
                    let operation = Operation::DoubleShift {
                        destination,
                        source,
                        direction,
                        count: ShiftCount::Cl,
                    };
                    let actual = machine.integer_effect(0x1000, &operation, Cancellation::NEVER);
                    let count = (raw & u64::from(ShiftCount::mask(width))) as u32;
                    if count > bits {
                        assert_eq!(actual, Err(EvalError::Unsupported(0x1000)));
                        continue;
                    }
                    actual.unwrap();
                    let a = old & width.mask();
                    let b = input & width.mask();
                    let expected = match direction {
                        DoubleShiftDirection::Left => {
                            ((((u128::from(a) << bits) | u128::from(b)) << count) >> bits) as u64
                        }
                        DoubleShiftDirection::Right => {
                            (((u128::from(b) << bits) | u128::from(a)) >> count) as u64
                        }
                    } & width.mask();
                    let preserved = if part == RegisterPart::Low16 {
                        old & !width.mask()
                    } else {
                        0
                    };
                    assert_eq!(
                        machine.known_register(Gpr::Rax).unwrap(),
                        preserved | expected
                    );
                    if count == 0 {
                        assert_eq!(machine.flags, flags);
                        continue;
                    }
                    let carry_bit = match direction {
                        DoubleShiftDirection::Left => bits - count,
                        DoubleShiftDirection::Right => count - 1,
                    };
                    assert_eq!(
                        machine.flags,
                        Flags {
                            carry: Some(a & (1 << carry_bit) != 0),
                            overflow: (count == 1).then_some((a ^ expected) >> (bits - 1) != 0),
                            zero: Some(expected == 0),
                            sign: Some(expected >> (bits - 1) != 0),
                            parity: Some((expected as u8).count_ones().is_multiple_of(2)),
                            auxiliary: None,
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn double_shift_zero_requires_a_write_and_does_not_read_its_source_register() {
        let destination = Location::Memory {
            address: Address {
                width: AddressWidth::W64,
                base: None,
                index: None,
                scale: 1,
                displacement: 0x6000,
            },
            width: Width::W32,
        };
        let operation = Operation::DoubleShift {
            destination,
            source: Register {
                parent: Gpr::Rdx,
                part: RegisterPart::Low32,
            },
            direction: DoubleShiftDirection::Left,
            count: ShiftCount::Immediate(0),
        };
        assert_eq!(
            Machine::strict().integer_effect(0x1000, &operation, Cancellation::NEVER),
            Err(EvalError::Memory {
                access: "write",
                address: 0x6000,
                bytes: 4
            })
        );
        for writable in [false, true] {
            let mut machine = Machine::strict();
            machine
                .map_memory(0x6000, vec![0x91, 0xe3, 0xf8, 0x69], writable)
                .unwrap();
            let result = machine.integer_effect(0x1000, &operation, Cancellation::NEVER);
            if writable {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(EvalError::Memory {
                        access: "write",
                        ..
                    })
                ));
            }
            assert_eq!(machine.read(destination).unwrap(), 0x69f8_e391);
        }
    }

    #[test]
    fn bmi2_register_shift_masks_the_count_and_keeps_every_flag() {
        let flags = Flags {
            carry: Some(true),
            overflow: Some(false),
            zero: None,
            sign: Some(true),
            parity: Some(false),
            auxiliary: Some(true),
        };
        for part in [RegisterPart::Low32, RegisterPart::Full64] {
            let width = part.width();
            let destination = Register {
                parent: Gpr::Rax,
                part,
            };
            let source = Location::Register {
                register: Register {
                    parent: Gpr::Rcx,
                    part,
                },
            };
            let count = Register {
                parent: Gpr::Rax,
                part: RegisterPart::Low8,
            };
            let value = 0x8fed_cba9_8765_4321;
            for operator in [Shift::Left, Shift::RightLogical, Shift::RightArithmetic] {
                for byte in 0..=255 {
                    let mut machine = Machine::strict();
                    machine.set_register(Gpr::Rax, 0xface_1234_5678_ff00 | byte);
                    machine.set_register(Gpr::Rcx, value);
                    machine.flags = flags;
                    let operation = Operation::FlaglessShift {
                        destination,
                        source,
                        operator,
                        count,
                    };
                    machine
                        .integer_effect(0x1000, &operation, Cancellation::NEVER)
                        .unwrap();
                    let distance = (byte % u64::from(width.bits())) as u32;
                    let expected = match (operator, part) {
                        (Shift::RightArithmetic, RegisterPart::Low32) => {
                            ((value as i32) >> distance) as u32 as u64
                        }
                        (Shift::RightArithmetic, _) => ((value as i64) >> distance) as u64,
                        (Shift::Left, _) => (value << distance) & width.mask(),
                        (Shift::RightLogical, _) => (value & width.mask()) >> distance,
                        _ => unreachable!(),
                    };
                    assert_eq!(machine.known_register(Gpr::Rax).unwrap(), expected);
                    assert_eq!(machine.flags, flags);
                }
            }
        }
    }

    #[test]
    fn rorx_preserves_flags_and_reads_memory_even_for_zero_count() {
        let flags = Flags {
            carry: Some(true),
            overflow: Some(false),
            zero: None,
            sign: Some(true),
            parity: Some(false),
            auxiliary: Some(true),
        };
        let value = 0x8fed_cba9_8765_4321u64;
        let old = 0xface_1234_5678_ff00;
        for part in [RegisterPart::Low32, RegisterPart::Full64] {
            let width = part.width();
            let destination = Register {
                parent: Gpr::Rax,
                part,
            };
            let memory = Location::Memory {
                address: Address {
                    width: AddressWidth::W64,
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: 0x6000,
                },
                width,
            };
            let register = Location::Register {
                register: Register {
                    parent: Gpr::Rcx,
                    part,
                },
            };
            for source in [register, memory] {
                for count in 0..width.bits() as u8 {
                    let mut machine = Machine::strict();
                    machine.set_register(Gpr::Rax, old);
                    machine.set_register(Gpr::Rcx, value);
                    machine.flags = flags;
                    let operation = Operation::FlaglessRotateRight {
                        destination,
                        source,
                        count,
                    };
                    if source == memory {
                        assert!(matches!(
                            machine.integer_effect(0x1000, &operation, Cancellation::NEVER),
                            Err(EvalError::Memory { access: "read", .. })
                        ));
                        assert_eq!(machine.known_register(Gpr::Rax), Ok(old));
                        assert_eq!(machine.flags, flags);
                        machine
                            .map_memory(
                                0x6000,
                                value.to_le_bytes()[..width.bits() as usize / 8].to_vec(),
                                false,
                            )
                            .unwrap();
                    }
                    machine
                        .integer_effect(0x1000, &operation, Cancellation::NEVER)
                        .unwrap();
                    let input = u128::from(value & width.mask());
                    let expected =
                        ((input >> count) | (input << (width.bits() - u32::from(count)))) as u64;
                    assert_eq!(
                        machine.known_register(Gpr::Rax),
                        Ok(expected & width.mask())
                    );
                    assert_eq!(machine.flags, flags);
                }
            }
        }
    }

    #[test]
    fn bit_scan_zero_keeps_only_architecturally_preserved_register_bits() {
        for reverse in [false, true] {
            let old = 0xaa55_1020_cafe_1234;
            for strict in [false, true] {
                for part in [
                    RegisterPart::Low16,
                    RegisterPart::Low32,
                    RegisterPart::Full64,
                ] {
                    let destination = Register {
                        parent: Gpr::Rax,
                        part,
                    };
                    let source = Register {
                        parent: Gpr::Rcx,
                        part,
                    };
                    let source = Location::Register { register: source };
                    let op = if reverse {
                        Operation::BitScanReverse {
                            destination,
                            source,
                        }
                    } else {
                        Operation::BitScanForward {
                            destination,
                            source,
                        }
                    };
                    let mut machine = if strict {
                        Machine::strict()
                    } else {
                        Machine::default()
                    };
                    machine.set_register(Gpr::Rax, old);
                    machine.set_register(Gpr::Rcx, 0);
                    machine.flags.carry = Some(true);
                    machine
                        .integer_effect(0x1000, &op, Cancellation::NEVER)
                        .unwrap();
                    assert_eq!(
                        machine.flags,
                        Flags {
                            zero: Some(true),
                            ..Flags::default()
                        }
                    );
                    let expected_known = if part == RegisterPart::Low16 {
                        !0xffff
                    } else {
                        0
                    };
                    assert_eq!(machine.gpr_known[Gpr::Rax as usize], expected_known);
                    assert!(
                        matches!(machine.read_register(destination), Err(EvalError::UninitializedRegister(found)) if found == destination)
                    );
                    assert_eq!(
                        machine.register(Gpr::Rax) & expected_known,
                        old & expected_known
                    );
                    let highest = u64::from(part.width().bits() - 1);
                    machine.set_register(Gpr::Rcx, (1 << highest) | 2);
                    machine
                        .integer_effect(0x1000, &op, Cancellation::NEVER)
                        .unwrap();
                    assert_eq!(
                        machine.flags,
                        Flags {
                            zero: Some(false),
                            ..Flags::default()
                        }
                    );
                    assert_eq!(
                        machine.known_register(Gpr::Rax).unwrap(),
                        (old & expected_known) | if reverse { highest } else { 1 }
                    );
                }
            }
        }
    }

    #[test]
    fn bsf_reads_memory_before_touching_the_destination_or_flags() {
        let destination = Register {
            parent: Gpr::Rax,
            part: RegisterPart::Full64,
        };
        let op = Operation::BitScanForward {
            destination,
            source: Location::Memory {
                address: Address {
                    width: AddressWidth::W64,
                    base: Some(Gpr::Rcx),
                    index: None,
                    scale: 1,
                    displacement: 0,
                },
                width: Width::W64,
            },
        };
        let mut machine = Machine::default();
        machine.set_register(Gpr::Rcx, 0x2000);
        machine.set_register(Gpr::Rax, 0x1234);
        machine.flags.zero = Some(false);
        assert_eq!(
            machine.integer_effect(0x1000, &op, Cancellation::NEVER),
            Err(EvalError::Memory {
                access: "read",
                address: 0x2000,
                bytes: 8
            })
        );
        assert_eq!(machine.known_register(Gpr::Rax), Ok(0x1234));
        assert_eq!(machine.flags.zero, Some(false));
    }
    use crate::ir::AddressWidth;

    #[test]
    fn negate_memory_has_subtraction_flags_at_fixed_width() {
        let address = 0x8000;
        let destination = Location::Memory {
            address: Address {
                base: None,
                index: None,
                scale: 1,
                displacement: address,
                width: AddressWidth::W64,
            },
            width: Width::W8,
        };
        for (original, result, auxiliary, parity) in [
            (0, 0, false, true),
            (1, 255, true, true),
            (128, 128, false, false),
        ] {
            let mut machine = Machine::default();
            machine.map_memory(address, vec![original], true).unwrap();
            machine
                .integer_effect(
                    0x1000,
                    &Operation::Negate { destination },
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(machine.read_memory(address, Width::W8).unwrap(), result);
            assert_eq!(
                machine.flags,
                Flags {
                    carry: Some(original != 0),
                    parity: Some(parity),
                    auxiliary: Some(auxiliary),
                    zero: Some(result == 0),
                    sign: Some(result & 128 != 0),
                    overflow: Some(original == 128),
                }
            );
        }
    }

    #[test]
    fn repeated_byte_copy_observes_overlap_in_the_direction_of_execution() {
        const BASE: u64 = 0x2000;
        for backwards in [false, true] {
            let mut machine = Machine::strict();
            machine.map_memory(BASE, vec![1, 2, 3, 4, 5], true).unwrap();
            let (source, destination, end, expected) = if backwards {
                (BASE + 4, BASE + 3, BASE - 1, 5)
            } else {
                (BASE, BASE + 1, BASE + 5, 1)
            };
            let flags = Flags {
                carry: Some(true),
                zero: Some(false),
                ..Flags::default()
            };
            machine.flags = flags;
            machine.set_register(Gpr::Rcx, 4);
            machine.set_register(Gpr::Rsi, source);
            machine.set_register(Gpr::Rdi, destination);
            machine.set_direction_flag(backwards);
            machine
                .repeat_byte(0x1000, RepeatByteOperator::Copy, Cancellation::NEVER)
                .unwrap();
            assert_eq!(machine.known_register(Gpr::Rcx).unwrap(), 0);
            assert_eq!(machine.known_register(Gpr::Rdi).unwrap(), end);
            assert_eq!(
                machine.known_register(Gpr::Rsi).unwrap(),
                if backwards { BASE } else { BASE + 4 }
            );
            assert_eq!(machine.flags, flags);
            assert_eq!(machine.direction_flag(), Some(backwards));
            for address in BASE..BASE + 5 {
                assert_eq!(machine.read_memory(address, Width::W8).unwrap(), expected);
            }
        }
    }

    #[test]
    fn repeated_byte_uses_no_pointer_or_direction_when_the_count_is_zero() {
        let mut machine = Machine::strict();
        machine.set_register(Gpr::Rcx, 0);
        for operator in [RepeatByteOperator::Copy, RepeatByteOperator::Fill] {
            machine
                .repeat_byte(0x1000, operator, Cancellation::NEVER)
                .unwrap();
            assert!(machine.known_register(Gpr::Rdi).is_err());
        }
        machine.set_register(Gpr::Rcx, 1);
        assert_eq!(
            machine.repeat_byte(0x1000, RepeatByteOperator::Copy, Cancellation::NEVER),
            Err(EvalError::UnknownDirection(0x1000))
        );
    }

    #[test]
    fn repeated_byte_updates_state_only_for_successful_bytes() {
        const BASE: u64 = 0x2000;
        for (budget_hit, expected_error) in [
            (
                false,
                EvalError::Memory {
                    access: "write",
                    address: BASE + 2,
                    bytes: 1,
                },
            ),
            (true, EvalError::RepeatBudget(0x1000)),
        ] {
            let mut machine = Machine::strict();
            machine.map_memory(BASE, vec![0; 2], true).unwrap();
            machine.set_register(Gpr::Rax, 0x4587);
            machine.set_register(Gpr::Rcx, 3);
            machine.set_register(Gpr::Rdi, BASE);
            machine.set_register(Gpr::Rsi, 17);
            machine.set_direction_flag(false);
            if budget_hit {
                machine.repeated_bytes = MAX_REPEATED_BYTES - 2;
            }
            assert_eq!(
                machine.repeat_byte(0x1000, RepeatByteOperator::Fill, Cancellation::NEVER),
                Err(expected_error)
            );
            assert_eq!(machine.known_register(Gpr::Rcx).unwrap(), 1);
            assert_eq!(machine.known_register(Gpr::Rdi).unwrap(), BASE + 2);
            assert_eq!(machine.known_register(Gpr::Rsi).unwrap(), 17);
            assert_eq!(machine.known_register(Gpr::Rax).unwrap(), 0x4587);
            assert_eq!(machine.read_memory(BASE, Width::W16).unwrap(), 0x8787);
        }
    }

    #[test]
    fn bit_reset_reports_the_old_bit_and_preserves_zero() {
        let destination = Register {
            parent: Gpr::Rax,
            part: RegisterPart::Low32,
        };
        for (original, expected_carry) in [
            (0xdead_beef_8000_0001, true),
            (0xdead_beef_0000_0001, false),
        ] {
            let mut machine = Machine::default();
            machine.set_register(Gpr::Rax, original);
            machine.flags = Flags {
                carry: Some(!expected_carry),
                parity: Some(false),
                auxiliary: Some(false),
                zero: Some(true),
                sign: Some(true),
                overflow: Some(true),
            };
            machine
                .integer_effect(
                    0x1000,
                    &Operation::BitReset {
                        destination,
                        bit: Value::Immediate {
                            bits: 63,
                            width: Width::W8,
                        },
                    },
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(machine.register(Gpr::Rax), 1);
            assert_eq!(
                machine.flags,
                Flags {
                    carry: Some(expected_carry),
                    zero: Some(true),
                    ..Flags::default()
                }
            );
        }
    }
}
