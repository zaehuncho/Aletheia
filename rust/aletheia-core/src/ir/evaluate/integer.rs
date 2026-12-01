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
            Operation::BitScanForward {
                destination,
                source,
            } => {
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
                    self.write_register(*destination, u64::from(value.trailing_zeros()))?;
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
                        if count == 0 || u32::from(count) >= bits {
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
                // A zero count still writes the destination, which clears
                // bits 63:32 of a 32-bit register, but keeps every flag.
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
    fn bsf_zero_keeps_only_architecturally_preserved_register_bits() {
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
                let op = Operation::BitScanForward {
                    destination,
                    source: Location::Register { register: source },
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
                machine.set_register(Gpr::Rcx, 1 << highest);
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
                    (old & expected_known) | highest
                );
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
