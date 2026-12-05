use super::*;
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm;
use iced_x86::{
    Code, ConditionCode, CpuidFeature, Decoder, DecoderOptions, EncodingKind,
    Instruction as Decoded, Mnemonic, OpKind, Register as Reg, RoundingControl,
};

mod evex;
mod fp16;
#[cfg(test)]
mod tests;

pub(crate) fn lift_function(
    image_base: Option<u64>,
    entry_va: u64,
    decoded: &[disasm::Instruction],
    mut warnings: Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Function, Cancelled> {
    let mut instructions = Vec::with_capacity(decoded.len());
    let mut unsupported = 0;
    for instruction in decoded {
        cancel.check()?;
        let source = Source {
            va: instruction.address,
            rva: image_base
                .and_then(|base| instruction.address.checked_sub(base))
                .and_then(|rva| u32::try_from(rva).ok()),
            byte_len: instruction.size,
        };
        let operation = lift_decoded(instruction).unwrap_or_else(|| {
            unsupported += 1;
            // `int imm8` (CD ib) never decodes as a branch, so its vector
            // never reaches `instruction.target`; trap termination matching
            // reads the vector through `direct_target` instead.
            let direct_target = if instruction.mnemonic == "int"
                && let [0xcd, vector] = instruction.bytes.as_slice()
            {
                Some(u64::from(*vector))
            } else {
                instruction.target
            };
            Operation::Unknown {
                mnemonic: instruction.mnemonic.clone(),
                direct_target,
            }
        });
        instructions.push(Instruction { source, operation });
    }
    if unsupported != 0 {
        warnings.push(format!(
            "{unsupported} instruction(s) have unknown Win64 IR effects."
        ));
    }
    Ok(Function {
        schema_version: SCHEMA_VERSION,
        entry_va,
        instructions,
        warnings,
        jump_tables: Vec::new(),
        indirect_targets: Vec::new(),
        shortcut_reads: Vec::new(),
        seh: None,
        cxx_eh: None,
        call_effects: Vec::new(),
    })
}

pub(crate) fn lift_decoded(i: &disasm::Instruction) -> Option<Operation> {
    lift(&decode(i)?, &i.bytes)
}

pub(crate) fn immediate_operand(i: &disasm::Instruction, operand: u8) -> Option<Value> {
    let native = decode(i)?;
    let operand = u32::from(operand);
    if operand >= native.op_count() {
        return None;
    }
    value(&native, operand).filter(|value| matches!(value, Value::Immediate { .. }))
}

fn decode(i: &disasm::Instruction) -> Option<Decoded> {
    let native = Decoder::with_ip(64, &i.bytes, i.address, DecoderOptions::NONE).decode();
    if native.is_invalid()
        || native.len() != i.bytes.len()
        || Some(native.next_ip()) != i.checked_end()
    {
        return None;
    }
    Some(native)
}

fn vex_length_is_128(bytes: &[u8]) -> bool {
    let Some(prefix) = bytes.iter().position(|&byte| matches!(byte, 0xc4 | 0xc5)) else {
        return false;
    };
    let length_byte = prefix + if bytes[prefix] == 0xc4 { 2 } else { 1 };
    bytes.get(length_byte).is_some_and(|byte| byte & 4 == 0)
}

fn lift(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    use Mnemonic::*;

    // The IR has no atomic or lock-elision effects.
    if i.has_lock_prefix() || i.has_xacquire_prefix() || i.has_xrelease_prefix() {
        return None;
    }
    let scalar_width = match i.code() {
        Code::Movss_xmm_xmmm32 | Code::Movss_xmmm32_xmm => Some(ScalarWidth::W32),
        Code::Movsd_xmm_xmmm64 | Code::Movsd_xmmm64_xmm => Some(ScalarWidth::W64),
        _ => None,
    };
    if let Some(width) = scalar_width {
        return Some(Operation::ScalarMove {
            destination: scalar_location(i, 0)?,
            source: scalar_location(i, 1)?,
            width,
        });
    }
    let avx_move = match i.code() {
        Code::VEX_Vmovss_xmm_xmm_xmm
        | Code::VEX_Vmovss_xmm_xmm_xmm_0F11
        | Code::VEX_Vmovss_xmm_m32
        | Code::VEX_Vmovss_m32_xmm => Some(ScalarWidth::W32),
        Code::VEX_Vmovsd_xmm_xmm_xmm
        | Code::VEX_Vmovsd_xmm_xmm_xmm_0F11
        | Code::VEX_Vmovsd_xmm_m64
        | Code::VEX_Vmovsd_m64_xmm => Some(ScalarWidth::W64),
        _ => None,
    };
    if let Some(width) = avx_move {
        if !vex_length_is_128(bytes) {
            return None;
        }
        return Some(match (scalar_location(i, 0)?, scalar_location(i, 1)?) {
            (
                ScalarLocation::Xmm {
                    register: destination,
                },
                ScalarLocation::Xmm { register: merge },
            ) => Operation::MergeAvxScalar {
                destination,
                merge,
                source: xmm_register(i.op2_register())?,
                width,
            },
            (
                ScalarLocation::Xmm {
                    register: destination,
                },
                ScalarLocation::Memory { address },
            ) => Operation::LoadAvxScalar {
                destination,
                address,
                width,
            },
            (destination @ ScalarLocation::Memory { .. }, source @ ScalarLocation::Xmm { .. }) => {
                Operation::ScalarMove {
                    destination,
                    source,
                    width,
                }
            }
            _ => return None,
        });
    }
    let arithmetic = match i.code() {
        Code::Addss_xmm_xmmm32 | Code::VEX_Vaddss_xmm_xmm_xmmm32 => {
            Some((ScalarOperator::Add, ScalarWidth::W32))
        }
        Code::Addsd_xmm_xmmm64 | Code::VEX_Vaddsd_xmm_xmm_xmmm64 => {
            Some((ScalarOperator::Add, ScalarWidth::W64))
        }
        Code::Subss_xmm_xmmm32 | Code::VEX_Vsubss_xmm_xmm_xmmm32 => {
            Some((ScalarOperator::Subtract, ScalarWidth::W32))
        }
        Code::Subsd_xmm_xmmm64 | Code::VEX_Vsubsd_xmm_xmm_xmmm64 => {
            Some((ScalarOperator::Subtract, ScalarWidth::W64))
        }
        Code::Mulss_xmm_xmmm32 | Code::VEX_Vmulss_xmm_xmm_xmmm32 => {
            Some((ScalarOperator::Multiply, ScalarWidth::W32))
        }
        Code::Mulsd_xmm_xmmm64 | Code::VEX_Vmulsd_xmm_xmm_xmmm64 => {
            Some((ScalarOperator::Multiply, ScalarWidth::W64))
        }
        Code::Divss_xmm_xmmm32 | Code::VEX_Vdivss_xmm_xmm_xmmm32 => {
            Some((ScalarOperator::Divide, ScalarWidth::W32))
        }
        Code::Divsd_xmm_xmmm64 | Code::VEX_Vdivsd_xmm_xmm_xmmm64 => {
            Some((ScalarOperator::Divide, ScalarWidth::W64))
        }
        Code::Minss_xmm_xmmm32 | Code::VEX_Vminss_xmm_xmm_xmmm32 => {
            Some((ScalarOperator::Minimum, ScalarWidth::W32))
        }
        Code::Minsd_xmm_xmmm64 | Code::VEX_Vminsd_xmm_xmm_xmmm64 => {
            Some((ScalarOperator::Minimum, ScalarWidth::W64))
        }
        Code::Maxss_xmm_xmmm32 | Code::VEX_Vmaxss_xmm_xmm_xmmm32 => {
            Some((ScalarOperator::Maximum, ScalarWidth::W32))
        }
        Code::Maxsd_xmm_xmmm64 | Code::VEX_Vmaxsd_xmm_xmm_xmmm64 => {
            Some((ScalarOperator::Maximum, ScalarWidth::W64))
        }
        _ => None,
    };
    if let Some((operator, width)) = arithmetic {
        let destination = xmm_register(i.op0_register())?;
        if i.encoding() == EncodingKind::VEX {
            if !vex_length_is_128(bytes) {
                return None;
            }
            return Some(Operation::AvxScalarArithmetic {
                destination,
                left: xmm_register(i.op1_register())?,
                source: scalar_location(i, 2)?,
                width,
                operator,
            });
        }
        return Some(Operation::ScalarArithmetic {
            destination,
            source: scalar_location(i, 1)?,
            width,
            operator,
        });
    }
    let sqrt_width = match i.code() {
        Code::Sqrtss_xmm_xmmm32 | Code::VEX_Vsqrtss_xmm_xmm_xmmm32 => Some(ScalarWidth::W32),
        Code::Sqrtsd_xmm_xmmm64 | Code::VEX_Vsqrtsd_xmm_xmm_xmmm64 => Some(ScalarWidth::W64),
        _ => None,
    };
    if let Some(width) = sqrt_width {
        let destination = xmm_register(i.op0_register())?;
        if i.encoding() == EncodingKind::VEX {
            if !vex_length_is_128(bytes) {
                return None;
            }
            return Some(Operation::AvxScalarSqrt {
                destination,
                merge: xmm_register(i.op1_register())?,
                source: scalar_location(i, 2)?,
                width,
            });
        }
        return Some(Operation::ScalarSqrt {
            destination,
            source: scalar_location(i, 1)?,
            width,
        });
    }
    let compare = match i.code() {
        Code::Comiss_xmm_xmmm32 | Code::VEX_Vcomiss_xmm_xmmm32 => {
            Some((ScalarCompareMode::Signaling, ScalarWidth::W32))
        }
        Code::Comisd_xmm_xmmm64 | Code::VEX_Vcomisd_xmm_xmmm64 => {
            Some((ScalarCompareMode::Signaling, ScalarWidth::W64))
        }
        Code::Ucomiss_xmm_xmmm32 | Code::VEX_Vucomiss_xmm_xmmm32 => {
            Some((ScalarCompareMode::Quiet, ScalarWidth::W32))
        }
        Code::Ucomisd_xmm_xmmm64 | Code::VEX_Vucomisd_xmm_xmmm64 => {
            Some((ScalarCompareMode::Quiet, ScalarWidth::W64))
        }
        _ => None,
    };
    if let Some((mode, width)) = compare {
        // The decoder accepts VEX.L=1 for these comparisons. Intel specifies
        // L=0 for portable behavior, so leave the other encoding unresolved.
        if i.encoding() == EncodingKind::VEX && !vex_length_is_128(bytes) {
            return None;
        }
        let ScalarLocation::Xmm { register: left } = scalar_location(i, 0)? else {
            return None;
        };
        return Some(Operation::ScalarCompare {
            left,
            right: scalar_location(i, 1)?,
            width,
            mode,
        });
    }
    if let Some(operation) = float_estimate(i, bytes).or_else(|| float_mask_compare(i, bytes)) {
        return Some(operation);
    }
    if let Some(conversion) = scalar_conversion(i, bytes).or_else(|| unsigned_scalar_conversion(i))
    {
        return Some(conversion);
    }
    if let Some(conversion) = packed_conversion(i, bytes).or_else(|| evex::packed_unsigned(i)) {
        return Some(conversion);
    }
    if let Some(conversion) = fp16::integer_conversion(i) {
        return Some(conversion);
    }
    if let Some(operation) = evex::move_mask(i).or_else(|| evex::fused(i, bytes)) {
        return Some(operation);
    }
    match i.code() {
        Code::Movq_xmm_xmmm64
        | Code::VEX_Vmovq_xmm_xmmm64
        | Code::EVEX_Vmovq_xmm_xmmm64
        | Code::Movq_xmmm64_xmm
        | Code::VEX_Vmovq_xmmm64_xmm
        | Code::EVEX_Vmovq_xmmm64_xmm => {
            let zero_above_xmm = i.encoding() != EncodingKind::Legacy;
            return Some(match (scalar_location(i, 0)?, scalar_location(i, 1)?) {
                (
                    ScalarLocation::Xmm {
                        register: destination,
                    },
                    ScalarLocation::Xmm { register: source },
                ) => Operation::CopyLow64BitsXmm {
                    destination,
                    source,
                    zero_above_xmm,
                },
                (
                    ScalarLocation::Xmm {
                        register: destination,
                    },
                    ScalarLocation::Memory { address },
                ) => Operation::BitsToXmm {
                    destination,
                    source: Location::Memory {
                        address,
                        width: Width::W64,
                    },
                    zero_above_xmm,
                },
                (ScalarLocation::Memory { address }, ScalarLocation::Xmm { register: source }) => {
                    Operation::XmmToBits {
                        destination: Location::Memory {
                            address,
                            width: Width::W64,
                        },
                        source,
                    }
                }
                _ => return None,
            });
        }
        Code::Movd_xmm_rm32
        | Code::Movq_xmm_rm64
        | Code::VEX_Vmovd_xmm_rm32
        | Code::VEX_Vmovq_xmm_rm64
        | Code::EVEX_Vmovd_xmm_rm32
        | Code::EVEX_Vmovq_xmm_rm64 => {
            return Some(Operation::BitsToXmm {
                destination: xmm_register(i.op0_register())?,
                source: location(i, 1)?,
                zero_above_xmm: i.encoding() != EncodingKind::Legacy,
            });
        }
        Code::Movd_rm32_xmm
        | Code::Movq_rm64_xmm
        | Code::VEX_Vmovd_rm32_xmm
        | Code::VEX_Vmovq_rm64_xmm
        | Code::EVEX_Vmovd_rm32_xmm
        | Code::EVEX_Vmovq_rm64_xmm => {
            return Some(Operation::XmmToBits {
                destination: location(i, 0)?,
                source: xmm_register(i.op1_register())?,
            });
        }
        _ => {}
    }
    match i.code() {
        Code::VEX_Vcvtph2ps_xmm_xmmm64 | Code::VEX_Vcvtph2ps_ymm_xmmm128 => {
            let (destination, width) = vector_register(i.op0_register())?;
            return Some(Operation::WidenF16 {
                destination,
                source: packed_location(i, 1)?,
                width,
            });
        }
        Code::VEX_Vcvtps2ph_xmmm64_xmm_imm8 | Code::VEX_Vcvtps2ph_xmmm128_ymm_imm8 => {
            let (source, width) = vector_register(i.op1_register())?;
            return Some(Operation::NarrowF16 {
                destination: packed_location(i, 0)?,
                source,
                width,
                rounding: F16Rounding::from_immediate(i.immediate8()),
            });
        }
        _ => {}
    }
    if matches!(
        i.code(),
        Code::Xorps_xmm_xmmm128 | Code::Xorpd_xmm_xmmm128 | Code::Pxor_xmm_xmmm128
    ) && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
    {
        return Some(Operation::ZeroXmm {
            destination: xmm_register(i.op0_register())?,
        });
    }
    let packed_dword = match i.code() {
        Code::Paddd_xmm_xmmm128 => Some(PackedDwordOperator::AddWrapping),
        Code::Pmulld_xmm_xmmm128 => Some(PackedDwordOperator::MultiplyLow),
        Code::Pminsd_xmm_xmmm128 => Some(PackedDwordOperator::SignedMinimum),
        Code::Pmaxsd_xmm_xmmm128 => Some(PackedDwordOperator::SignedMaximum),
        _ => None,
    };
    if let Some(operator) = packed_dword {
        return Some(Operation::PackedDword {
            destination: xmm_register(i.op0_register())?,
            source: packed_location(i, 1)?,
            operator,
        });
    }
    if i.code() == Code::Psrldq_xmm_imm8 {
        return Some(Operation::ShiftXmmBytesRight {
            destination: xmm_register(i.op0_register())?,
            count: i.immediate8(),
        });
    }
    let packed_alignment = match i.code() {
        Code::Movaps_xmm_xmmm128
        | Code::Movaps_xmmm128_xmm
        | Code::Movapd_xmm_xmmm128
        | Code::Movapd_xmmm128_xmm
        | Code::Movdqa_xmm_xmmm128
        | Code::Movdqa_xmmm128_xmm => Some(true),
        Code::Movups_xmm_xmmm128
        | Code::Movups_xmmm128_xmm
        | Code::Movupd_xmm_xmmm128
        | Code::Movupd_xmmm128_xmm
        | Code::Movdqu_xmm_xmmm128
        | Code::Movdqu_xmmm128_xmm => Some(false),
        _ => None,
    };
    if let Some(aligned) = packed_alignment {
        return Some(match (scalar_location(i, 0)?, scalar_location(i, 1)?) {
            (
                ScalarLocation::Xmm {
                    register: destination,
                },
                ScalarLocation::Xmm { register: source },
            ) => Operation::CopyXmm {
                destination,
                source,
            },
            (
                ScalarLocation::Xmm {
                    register: destination,
                },
                ScalarLocation::Memory { address },
            ) => Operation::LoadXmm {
                destination,
                address,
                aligned,
            },
            (ScalarLocation::Memory { address }, ScalarLocation::Xmm { register: source }) => {
                Operation::StoreXmm {
                    source,
                    address,
                    aligned,
                }
            }
            _ => return None,
        });
    }
    if i.encoding() == EncodingKind::VEX {
        match i.mnemonic() {
            Vmovaps | Vmovapd | Vmovdqa => return vex_packed_move(i, true),
            Vmovups | Vmovupd | Vmovdqu => return vex_packed_move(i, false),
            Vxorps | Vxorpd | Vpxor
                if i.op2_kind() == OpKind::Register && i.op1_register() == i.op2_register() =>
            {
                return Some(Operation::ZeroVector {
                    destination: *Xmm::ALL.get(i.op0_register().number())?,
                });
            }
            Vzeroupper => return Some(Operation::ZeroVectorUpper),
            Vzeroall => return Some(Operation::ZeroVectors),
            _ => {
                if let Some(operation) = vex_packed_float(i).or_else(|| vex_fma(i, bytes)) {
                    return Some(operation);
                }
            }
        }
    }
    let mxcsr_load = match i.code() {
        Code::Ldmxcsr_m32 | Code::VEX_Vldmxcsr_m32 => Some(true),
        Code::Stmxcsr_m32 | Code::VEX_Vstmxcsr_m32 => Some(false),
        _ => None,
    };
    if let Some(load) = mxcsr_load {
        let ScalarLocation::Memory { address } = scalar_location(i, 0)? else {
            return None;
        };
        return Some(if load {
            Operation::LoadMxcsr { address }
        } else {
            Operation::StoreMxcsr { address }
        });
    }
    if i.is_jcc_short_or_near() && i.op0_kind() == OpKind::NearBranch64 {
        return Some(Operation::Branch {
            condition: condition(i.condition_code())?,
            target_va: i.near_branch64(),
            fallthrough_va: i.next_ip(),
        });
    }
    if matches!(
        i.mnemonic(),
        Cmova
            | Cmovae
            | Cmovb
            | Cmovbe
            | Cmove
            | Cmovg
            | Cmovge
            | Cmovl
            | Cmovle
            | Cmovne
            | Cmovno
            | Cmovnp
            | Cmovns
            | Cmovo
            | Cmovp
            | Cmovs
    ) {
        let destination = register(i.op0_register())?;
        let source = location(i, 1)?;
        if destination.part.width() != source.width() || source.width() == Width::W8 {
            return None;
        }
        return Some(Operation::ConditionalMove {
            destination,
            source,
            condition: condition(i.condition_code())?,
        });
    }
    Some(match i.mnemonic() {
        Cld | Std => Operation::SetDirection {
            backwards: i.mnemonic() == Std,
        },
        Movsb | Stosb
            if i.has_rep_prefix()
                && !i.has_repne_prefix()
                && i.segment_prefix() == iced_x86::Register::None
                && i.op0_kind() == OpKind::MemoryESRDI
                && (i.mnemonic() == Stosb || i.op1_kind() == OpKind::MemorySegRSI) =>
        {
            Operation::RepeatByte {
                operator: if i.mnemonic() == Movsb {
                    RepeatByteOperator::Copy
                } else {
                    RepeatByteOperator::Fill
                },
            }
        }
        Nop => Operation::Nop,
        Seta | Setae | Setb | Setbe | Sete | Setg | Setge | Setl | Setle | Setne | Setno
        | Setnp | Setns | Seto | Setp | Sets => {
            let destination = location(i, 0)?;
            if destination.width() != Width::W8 {
                return None;
            }
            Operation::SetCondition {
                destination,
                condition: condition(i.condition_code())?,
            }
        }
        Mov | Movzx | Movsx | Movsxd => {
            let destination = location(i, 0)?;
            let source = value(i, 1)?;
            let extend = match i.mnemonic() {
                Mov if destination.width() == source.width() => Extend::None,
                Movzx if destination.width().bits() > source.width().bits() => Extend::Zero,
                Movsx | Movsxd if destination.width().bits() > source.width().bits() => {
                    Extend::Sign
                }
                _ => return None,
            };
            Operation::Move {
                destination,
                source,
                extend,
            }
        }
        Lea => Operation::Address {
            destination: register(i.op0_register())?,
            address: address(i)?,
        },
        Add | Sub | And | Or | Xor => {
            let destination = location(i, 0)?;
            let source = value(i, 1)?;
            if destination.width() != source.width() {
                return None;
            }
            let (operator, flags) = match i.mnemonic() {
                Add => (Alu::Add, FlagEffects::Arithmetic),
                Sub => (Alu::Subtract, FlagEffects::Arithmetic),
                And => (Alu::And, FlagEffects::Logical),
                Or => (Alu::Or, FlagEffects::Logical),
                _ => (Alu::Xor, FlagEffects::Logical),
            };
            Operation::Update {
                destination,
                operator,
                source,
                flags,
            }
        }
        Adc | Sbb => {
            let destination = location(i, 0)?;
            let source = value(i, 1)?;
            if destination.width() != source.width() {
                return None;
            }
            Operation::CarryArithmetic {
                destination,
                operator: if i.mnemonic() == Adc {
                    CarryOp::Add
                } else {
                    CarryOp::Subtract
                },
                source,
            }
        }
        Inc | Dec => {
            let destination = location(i, 0)?;
            Operation::Update {
                destination,
                operator: if i.mnemonic() == Inc {
                    Alu::Add
                } else {
                    Alu::Subtract
                },
                source: Value::Immediate {
                    width: destination.width(),
                    bits: 1,
                },
                flags: FlagEffects::PreserveCarry,
            }
        }
        Cmp | Test => {
            let left = value(i, 0)?;
            let right = value(i, 1)?;
            if left.width() != right.width() {
                return None;
            }
            let (operator, flags) = if i.mnemonic() == Cmp {
                (Alu::Subtract, FlagEffects::Arithmetic)
            } else {
                (Alu::And, FlagEffects::Logical)
            };
            Operation::Compare {
                left,
                operator,
                right,
                flags,
            }
        }
        Mul | Imul if i.op_count() == 1 => Operation::WideMultiply {
            factor: location(i, 0)?,
            signed: i.mnemonic() == Imul,
        },
        Imul if matches!(i.op_count(), 2 | 3) => {
            let destination = register(i.op0_register())?;
            let count = i.op_count();
            let left = value(i, count - 2)?;
            let right = value(i, count - 1)?;
            if destination.part.width() != left.width() || left.width() != right.width() {
                return None;
            }
            Operation::Multiply {
                destination,
                left,
                right,
            }
        }
        // CDQE and CWDE sign-extend the accumulator in place, exactly like
        // `movsxd rax, eax` and `movsx eax, ax`. iced reports no operands for
        // them, so the registers are explicit. They do not touch RDX or flags.
        Cdqe | Cwde if matches!(i.code(), Code::Cdqe | Code::Cwde) => {
            let (destination, source) = if i.code() == Code::Cdqe {
                (RegisterPart::Full64, RegisterPart::Low32)
            } else {
                (RegisterPart::Low32, RegisterPart::Low16)
            };
            let rax = |part| Location::Register {
                register: Register {
                    parent: Gpr::Rax,
                    part,
                },
            };
            Operation::Move {
                destination: rax(destination),
                source: Value::Read {
                    location: rax(source),
                },
                extend: Extend::Sign,
            }
        }
        Cbw | Cwd | Cdq | Cqo => Operation::SignExtendDividend {
            width: match i.mnemonic() {
                Cbw => Width::W8,
                Cwd => Width::W16,
                Cdq => Width::W32,
                _ => Width::W64,
            },
        },
        Idiv if i.op_count() == 1 => Operation::SignedDivide {
            divisor: location(i, 0)?,
        },
        Div if i.op_count() == 1 => Operation::UnsignedDivide {
            divisor: location(i, 0)?,
        },
        Bt if i.op0_kind() == OpKind::Register => Operation::BitTest {
            base: register(i.op0_register())?,
            bit: value(i, 1)?,
        },
        Bsf => Operation::BitScanForward {
            destination: register(i.op0_register())?,
            source: location(i, 1)?,
        },
        Bsr => Operation::BitScanReverse {
            destination: register(i.op0_register())?,
            source: location(i, 1)?,
        },
        Btc if i.op0_kind() == OpKind::Register => Operation::BitComplement {
            destination: register(i.op0_register())?,
            bit: value(i, 1)?,
        },
        Btr if i.op0_kind() == OpKind::Register => Operation::BitReset {
            destination: register(i.op0_register())?,
            bit: value(i, 1)?,
        },
        Bts if i.op0_kind() == OpKind::Register => Operation::BitSet {
            destination: register(i.op0_register())?,
            bit: value(i, 1)?,
        },
        Neg => Operation::Negate {
            destination: location(i, 0)?,
        },
        Not if i.op0_kind() == OpKind::Register => Operation::BitNot {
            destination: register(i.op0_register())?,
            operator: BitwiseUnary::Not,
        },
        // BSWAP with a 16-bit operand is undefined, so only 32- and 64-bit
        // registers are lifted. A 32-bit swap clears bits 63:32.
        Bswap if matches!(i.code(), Code::Bswap_r32 | Code::Bswap_r64) => {
            let destination = register(i.op0_register())?;
            if !matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64) {
                return None;
            }
            Operation::BitNot {
                destination,
                operator: BitwiseUnary::ByteSwap,
            }
        }
        // SAL (the /6 alias) stays unlifted.
        Shl | Shr | Sar | Rol | Ror => {
            let destination = location(i, 0)?;
            let width = destination.width();
            let operator = match i.mnemonic() {
                Shl => Shift::Left,
                Shr => Shift::RightLogical,
                Sar => Shift::RightArithmetic,
                Rol => Shift::RotateLeft,
                _ => Shift::RotateRight,
            };
            let count = match i.op1_kind() {
                OpKind::Immediate8 => {
                    let count = i.immediate8() & ShiftCount::mask(width);
                    if !ShiftCount::valid_immediate(count, destination, operator) {
                        return None;
                    }
                    ShiftCount::Immediate(count)
                }
                OpKind::Register if i.op1_register() == Reg::CL => ShiftCount::Cl,
                _ => return None,
            };
            Operation::Shift {
                destination,
                operator,
                count,
            }
        }
        Shlx | Shrx | Sarx => {
            let destination = register(i.op0_register())?;
            let source = location(i, 1)?;
            let encoded_count = register(i.op2_register())?;
            if encoded_count.part != destination.part {
                return None;
            }
            let count = Register {
                part: RegisterPart::Low8,
                ..encoded_count
            };
            let operator = match i.mnemonic() {
                Shlx => Shift::Left,
                Shrx => Shift::RightLogical,
                _ => Shift::RightArithmetic,
            };
            if !operator.valid_flagless(destination, source, count) {
                return None;
            }
            Operation::FlaglessShift {
                destination,
                source,
                operator,
                count,
            }
        }
        Rorx => {
            let destination = register(i.op0_register())?;
            let source = location(i, 1)?;
            if i.op2_kind() != OpKind::Immediate8 {
                return None;
            }
            let count = i.immediate8() & ShiftCount::mask(destination.part.width());
            if !ShiftCount::valid_rotate_right_immediate(destination, source, count) {
                return None;
            }
            Operation::FlaglessRotateRight {
                destination,
                source,
                count,
            }
        }
        Shld | Shrd => {
            let destination = location(i, 0)?;
            let source = register(i.op1_register())?;
            let count = match i.op2_kind() {
                OpKind::Immediate8 => {
                    ShiftCount::Immediate(i.immediate8() & ShiftCount::mask(destination.width()))
                }
                OpKind::Register if i.op2_register() == Reg::CL => ShiftCount::Cl,
                _ => return None,
            };
            if !count.valid_double_shift(destination, source) {
                return None;
            }
            let direction = if i.mnemonic() == Shld {
                DoubleShiftDirection::Left
            } else {
                DoubleShiftDirection::Right
            };
            Operation::DoubleShift {
                destination,
                source,
                direction,
                count,
            }
        }
        Rcl | Rcr => {
            let destination = location(i, 0)?;
            let count = match i.op1_kind() {
                OpKind::Immediate8 => {
                    ShiftCount::Immediate(i.immediate8() & ShiftCount::mask(destination.width()))
                }
                OpKind::Register if i.op1_register() == Reg::CL => ShiftCount::Cl,
                _ => return None,
            };
            Operation::CarryRotate {
                destination,
                direction: if i.mnemonic() == Rcl {
                    CarryRotateDirection::Left
                } else {
                    CarryRotateDirection::Right
                },
                count,
            }
        }
        Clc | Stc | Cmc => Operation::CarryControl {
            control: match i.mnemonic() {
                Clc => CarryControl::Clear,
                Stc => CarryControl::Set,
                _ => CarryControl::Complement,
            },
        },
        Push | Pop if i.op0_kind() == OpKind::Register => {
            let register = register(i.op0_register())?;
            if register.part != RegisterPart::Full64 {
                return None;
            }
            if i.mnemonic() == Push {
                Operation::Push { source: register }
            } else {
                Operation::Pop {
                    destination: register,
                }
            }
        }
        Jmp => Operation::Jump { target: target(i)? },
        Call => Operation::Call {
            target: target(i)?,
            return_va: i.next_ip(),
        },
        Ret if i.code() == Code::Retnq => Operation::Return { stack_adjust: 0 },
        Ret if i.code() == Code::Retnq_imm16 => Operation::Return {
            stack_adjust: i.immediate16(),
        },
        _ => return None,
    })
}

fn target(i: &Decoded) -> Option<Target> {
    if i.op0_kind() == OpKind::NearBranch64 {
        return Some(Target::Direct {
            va: i.near_branch64(),
        });
    }
    if matches!(i.code(), Code::Call_rm64 | Code::Jmp_rm64) {
        let location = location(i, 0)?;
        return Some(Target::Indirect { location });
    }
    None
}

fn scalar_conversion(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    use {Code::*, ScalarWidth::*};
    let width = match i.code() {
        Cvtsi2ss_xmm_rm32 | Cvtsi2ss_xmm_rm64 => Some(W32),
        Cvtsi2sd_xmm_rm32 | Cvtsi2sd_xmm_rm64 => Some(W64),
        _ => None,
    };
    if let Some(width) = width {
        return Some(Operation::SignedToScalar {
            destination: xmm_register(i.op0_register())?,
            source: location(i, 1)?,
            width,
        });
    }
    let direction = match i.code() {
        Cvtss2sd_xmm_xmmm32 | VEX_Vcvtss2sd_xmm_xmm_xmmm32 => Some((W32, W64)),
        Cvtsd2ss_xmm_xmmm64 | VEX_Vcvtsd2ss_xmm_xmm_xmmm64 => Some((W64, W32)),
        _ => None,
    };
    if let Some((from, to)) = direction {
        let merge = if i.encoding() == EncodingKind::VEX {
            if !vex_length_is_128(bytes) {
                return None;
            }
            Some(xmm_register(i.op1_register())?)
        } else {
            None
        };
        return Some(Operation::ConvertScalar {
            destination: xmm_register(i.op0_register())?,
            source: scalar_location(i, 1 + u32::from(merge.is_some()))?,
            from,
            to,
            merge,
        });
    }
    let (width, truncate) = match i.code() {
        Cvtss2si_r32_xmmm32 | Cvtss2si_r64_xmmm32 => (W32, false),
        Cvtsd2si_r32_xmmm64 | Cvtsd2si_r64_xmmm64 => (W64, false),
        Cvttss2si_r32_xmmm32 | Cvttss2si_r64_xmmm32 => (W32, true),
        Cvttsd2si_r32_xmmm64 | Cvttsd2si_r64_xmmm64 => (W64, true),
        _ => return None,
    };
    Some(Operation::ScalarToSigned {
        destination: register(i.op0_register())?,
        source: scalar_location(i, 1)?,
        width,
        truncate,
    })
}

fn xmm_register(register: Reg) -> Option<Xmm> {
    if !register.is_xmm() {
        return None;
    }
    Xmm::ALL.get(register.number()).copied()
}

fn embedded_rounding(i: &Decoded) -> Option<EmbeddedRounding> {
    match i.rounding_control() {
        RoundingControl::None => None,
        RoundingControl::RoundToNearest => Some(EmbeddedRounding::NearestEven),
        RoundingControl::RoundDown => Some(EmbeddedRounding::Down),
        RoundingControl::RoundUp => Some(EmbeddedRounding::Up),
        RoundingControl::RoundTowardZero => Some(EmbeddedRounding::TowardZero),
    }
}

fn integer_rounding(i: &Decoded, truncate: bool) -> FloatToIntegerRounding {
    if truncate {
        FloatToIntegerRounding::Truncate {
            suppress_exceptions: i.suppress_all_exceptions(),
        }
    } else {
        embedded_rounding(i).map_or(FloatToIntegerRounding::Mxcsr, |rounding| {
            FloatToIntegerRounding::Embedded { rounding }
        })
    }
}

fn unsigned_scalar_conversion(i: &Decoded) -> Option<Operation> {
    use {Code::*, ScalarWidth::*};
    let output = match i.code() {
        EVEX_Vcvtusi2ss_xmm_xmm_rm32_er | EVEX_Vcvtusi2ss_xmm_xmm_rm64_er => Some(W32),
        EVEX_Vcvtusi2sd_xmm_xmm_rm32_er | EVEX_Vcvtusi2sd_xmm_xmm_rm64_er => Some(W64),
        _ => None,
    };
    if let Some(width) = output {
        // The 32-bit unsigned-to-double form is exact and ignores ER.
        let rounding = if i.code() == EVEX_Vcvtusi2sd_xmm_xmm_rm32_er {
            None
        } else {
            embedded_rounding(i)
        };
        return Some(Operation::UnsignedToScalar {
            destination: xmm_register(i.op0_register())?,
            merge: xmm_register(i.op1_register())?,
            source: location(i, 2)?,
            width,
            rounding,
        });
    }
    let (width, truncate) = match i.code() {
        EVEX_Vcvtss2usi_r32_xmmm32_er | EVEX_Vcvtss2usi_r64_xmmm32_er => (W32, false),
        EVEX_Vcvtsd2usi_r32_xmmm64_er | EVEX_Vcvtsd2usi_r64_xmmm64_er => (W64, false),
        EVEX_Vcvttss2usi_r32_xmmm32_sae | EVEX_Vcvttss2usi_r64_xmmm32_sae => (W32, true),
        EVEX_Vcvttsd2usi_r32_xmmm64_sae | EVEX_Vcvttsd2usi_r64_xmmm64_sae => (W64, true),
        _ => return None,
    };
    Some(Operation::ScalarToUnsigned {
        destination: register(i.op0_register())?,
        source: scalar_location(i, 1)?,
        width,
        rounding: integer_rounding(i, truncate),
    })
}

fn packed_conversion(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    use {Code::*, PackedConversion::*};
    let kind = match i.code() {
        Cvtdq2ps_xmm_xmmm128 | VEX_Vcvtdq2ps_xmm_xmmm128 | VEX_Vcvtdq2ps_ymm_ymmm256 => DqToPs,
        Cvtdq2pd_xmm_xmmm64 | VEX_Vcvtdq2pd_xmm_xmmm64 | VEX_Vcvtdq2pd_ymm_xmmm128 => DqToPd,
        Cvtps2pd_xmm_xmmm64 | VEX_Vcvtps2pd_xmm_xmmm64 | VEX_Vcvtps2pd_ymm_xmmm128 => PsToPd,
        Cvtpd2ps_xmm_xmmm128 | VEX_Vcvtpd2ps_xmm_xmmm128 | VEX_Vcvtpd2ps_xmm_ymmm256 => PdToPs,
        Cvtps2dq_xmm_xmmm128 | VEX_Vcvtps2dq_xmm_xmmm128 | VEX_Vcvtps2dq_ymm_ymmm256 => PsToDq,
        Cvttps2dq_xmm_xmmm128 | VEX_Vcvttps2dq_xmm_xmmm128 | VEX_Vcvttps2dq_ymm_ymmm256 => {
            TruncatePsToDq
        }
        Cvtpd2dq_xmm_xmmm128 | VEX_Vcvtpd2dq_xmm_xmmm128 | VEX_Vcvtpd2dq_xmm_ymmm256 => PdToDq,
        Cvttpd2dq_xmm_xmmm128 | VEX_Vcvttpd2dq_xmm_xmmm128 | VEX_Vcvttpd2dq_xmm_ymmm256 => {
            TruncatePdToDq
        }
        _ => return None,
    };
    let vex = i.encoding() == EncodingKind::VEX;
    let encoded_bytes = if vex && !vex_length_is_128(bytes) {
        32
    } else {
        16
    };
    let (input, output) = kind.element_widths();
    Some(Operation::PackedConvert {
        destination: vector_register(i.op0_register())?.0,
        source: packed_location(i, 1)?,
        conversion: kind,
        lanes: encoded_bytes / input.bytes().max(output.bytes()),
        vex,
    })
}

fn vector_register(register: Reg) -> Option<(Xmm, VectorWidth)> {
    let width = if register.is_xmm() {
        VectorWidth::W128
    } else if register.is_ymm() {
        VectorWidth::W256
    } else {
        return None;
    };
    Some((*Xmm::ALL.get(register.number())?, width))
}

fn float_estimate(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    use {Code::*, FloatEstimate::*};
    let (operation, scalar) = match i.code() {
        Rcpss_xmm_xmmm32 | VEX_Vrcpss_xmm_xmm_xmmm32 => (Reciprocal, true),
        Rsqrtss_xmm_xmmm32 | VEX_Vrsqrtss_xmm_xmm_xmmm32 => (ReciprocalSquareRoot, true),
        Rcpps_xmm_xmmm128 | VEX_Vrcpps_xmm_xmmm128 | VEX_Vrcpps_ymm_ymmm256 => (Reciprocal, false),
        Rsqrtps_xmm_xmmm128 | VEX_Vrsqrtps_xmm_xmmm128 | VEX_Vrsqrtps_ymm_ymmm256 => {
            (ReciprocalSquareRoot, false)
        }
        _ => return None,
    };
    let vex = i.encoding() == EncodingKind::VEX;
    let merge = if vex && scalar {
        if !vex_length_is_128(bytes) {
            return None;
        }
        Some(xmm_register(i.op1_register())?)
    } else {
        None
    };
    let (destination, width) = vector_register(i.op0_register())?;
    Some(Operation::EstimateFloat {
        destination,
        source: packed_location(i, 1 + u32::from(merge.is_some()))?,
        operation,
        vector_width: (!scalar).then_some(width),
        merge,
        vex,
    })
}

fn float_mask_compare(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    let (element_width, scalar) = match i.code() {
        Code::Cmpss_xmm_xmmm32_imm8 | Code::VEX_Vcmpss_xmm_xmm_xmmm32_imm8 => {
            (ScalarWidth::W32, true)
        }
        Code::Cmpsd_xmm_xmmm64_imm8 | Code::VEX_Vcmpsd_xmm_xmm_xmmm64_imm8 => {
            (ScalarWidth::W64, true)
        }
        Code::Cmpps_xmm_xmmm128_imm8
        | Code::VEX_Vcmpps_xmm_xmm_xmmm128_imm8
        | Code::VEX_Vcmpps_ymm_ymm_ymmm256_imm8 => (ScalarWidth::W32, false),
        Code::Cmppd_xmm_xmmm128_imm8
        | Code::VEX_Vcmppd_xmm_xmm_xmmm128_imm8
        | Code::VEX_Vcmppd_ymm_ymm_ymmm256_imm8 => (ScalarWidth::W64, false),
        _ => return None,
    };
    let vex = i.encoding() == EncodingKind::VEX;
    if scalar && vex && !vex_length_is_128(bytes) {
        return None;
    }
    let (destination, width) = vector_register(i.op0_register())?;
    let lhs = vector_register(i.op_register(u32::from(vex)))?.0;
    let rhs = packed_location(i, 1 + u32::from(vex))?;
    Some(Operation::FloatMaskCompare {
        destination,
        lhs,
        rhs,
        predicate: FloatPredicate::from_immediate(i.immediate8(), vex),
        element_width,
        vector_width: (!scalar).then_some(width),
        vex,
    })
}

fn vex_packed_move(i: &Decoded, aligned: bool) -> Option<Operation> {
    let register_operand = u32::from(i.op0_kind() == OpKind::Memory);
    let (_, width) = vector_register(i.op_register(register_operand))?;
    let register = |operand| vector_register(i.op_register(operand)).map(|(register, _)| register);
    let memory = || {
        if matches!(i.memory_segment(), Reg::FS | Reg::GS) {
            return None;
        }
        address(i)
    };
    Some(match (i.op0_kind(), i.op1_kind()) {
        (OpKind::Register, OpKind::Register) => Operation::CopyVector {
            destination: register(0)?,
            source: register(1)?,
            width,
        },
        (OpKind::Register, OpKind::Memory) => Operation::LoadVector {
            destination: register(0)?,
            address: memory()?,
            width,
            aligned,
        },
        (OpKind::Memory, OpKind::Register) => Operation::StoreVector {
            source: register(1)?,
            address: memory()?,
            width,
            aligned,
        },
        _ => return None,
    })
}

fn vex_packed_float(i: &Decoded) -> Option<Operation> {
    use Mnemonic::*;
    let (operator, element_width) = match i.mnemonic() {
        Vaddps => (Some(ScalarOperator::Add), ScalarWidth::W32),
        Vaddpd => (Some(ScalarOperator::Add), ScalarWidth::W64),
        Vsubps => (Some(ScalarOperator::Subtract), ScalarWidth::W32),
        Vsubpd => (Some(ScalarOperator::Subtract), ScalarWidth::W64),
        Vmulps => (Some(ScalarOperator::Multiply), ScalarWidth::W32),
        Vmulpd => (Some(ScalarOperator::Multiply), ScalarWidth::W64),
        Vdivps => (Some(ScalarOperator::Divide), ScalarWidth::W32),
        Vdivpd => (Some(ScalarOperator::Divide), ScalarWidth::W64),
        Vminps => (Some(ScalarOperator::Minimum), ScalarWidth::W32),
        Vminpd => (Some(ScalarOperator::Minimum), ScalarWidth::W64),
        Vmaxps => (Some(ScalarOperator::Maximum), ScalarWidth::W32),
        Vmaxpd => (Some(ScalarOperator::Maximum), ScalarWidth::W64),
        Vsqrtps => (None, ScalarWidth::W32),
        Vsqrtpd => (None, ScalarWidth::W64),
        _ => return None,
    };
    let (destination, width) = vector_register(i.op0_register())?;
    let source_index = if operator.is_some() { 2 } else { 1 };
    let source = packed_location(i, source_index)?;
    Some(if let Some(operator) = operator {
        Operation::AvxPackedArithmetic {
            destination,
            left: vector_register(i.op1_register())?.0,
            source,
            width,
            element_width,
            operator,
        }
    } else {
        Operation::AvxPackedSqrt {
            destination,
            source,
            width,
            element_width,
        }
    })
}

fn vex_fma(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    if !i.cpuid_features().contains(&CpuidFeature::FMA) {
        return None;
    }
    let prefix = bytes.iter().position(|&byte| byte == 0xc4)?;
    let &[map, options, opcode] = bytes.get(prefix + 1..prefix + 4)? else {
        return None;
    };
    // FMA3 uses the VEX.66.0F38 map. The opcode carries the order, operation,
    // and scalar/packed form. W selects the element width and L the vector width.
    if map & 0x1f != 2 || options & 3 != 1 {
        return None;
    }
    let (order, operator, scalar) = fma_operation(opcode)?;
    if scalar && options & 4 != 0 {
        return None;
    }
    let (destination, width) = vector_register(i.op0_register())?;
    let element_width = if options & 0x80 == 0 {
        ScalarWidth::W32
    } else {
        ScalarWidth::W64
    };
    Some(Operation::FusedMultiplyAdd {
        destination,
        second: vector_register(i.op1_register())?.0,
        third: packed_location(i, 2)?,
        order,
        operator,
        element_width,
        vector_width: (!scalar).then_some(width),
    })
}

fn fma_operation(opcode: u8) -> Option<(FmaOrder, FmaOperator, bool)> {
    let order = match opcode >> 4 {
        9 => FmaOrder::Order132,
        10 => FmaOrder::Order213,
        11 => FmaOrder::Order231,
        _ => return None,
    };
    let (operator, scalar) = match opcode & 15 {
        6 => (FmaOperator::MultiplyAddSubtract, false),
        7 => (FmaOperator::MultiplySubtractAdd, false),
        8 | 9 => (FmaOperator::MultiplyAdd, opcode & 1 != 0),
        10 | 11 => (FmaOperator::MultiplySubtract, opcode & 1 != 0),
        12 | 13 => (FmaOperator::NegativeMultiplyAdd, opcode & 1 != 0),
        14 | 15 => (FmaOperator::NegativeMultiplySubtract, opcode & 1 != 0),
        _ => return None,
    };
    Some((order, operator, scalar))
}

fn packed_location(i: &Decoded, operand: u32) -> Option<PackedLocation> {
    match i.op_kind(operand) {
        OpKind::Register => Some(PackedLocation::Register {
            register: vector_register(i.op_register(operand))?.0,
        }),
        OpKind::Memory if !matches!(i.memory_segment(), Reg::FS | Reg::GS) => {
            Some(PackedLocation::Memory {
                address: address(i)?,
            })
        }
        _ => None,
    }
}

fn scalar_location(i: &Decoded, operand: u32) -> Option<ScalarLocation> {
    match i.op_kind(operand) {
        OpKind::Register => Some(ScalarLocation::Xmm {
            register: xmm_register(i.op_register(operand))?,
        }),
        OpKind::Memory if !matches!(i.memory_segment(), Reg::FS | Reg::GS) => {
            Some(ScalarLocation::Memory {
                address: address(i)?,
            })
        }
        _ => None,
    }
}

fn location(i: &Decoded, operand: u32) -> Option<Location> {
    match i.op_kind(operand) {
        OpKind::Register => Some(Location::Register {
            register: register(i.op_register(operand))?,
        }),
        OpKind::Memory if !matches!(i.memory_segment(), Reg::FS | Reg::GS) => {
            Some(Location::Memory {
                address: address(i)?,
                width: Width::from_bytes(i.memory_size().size())?,
            })
        }
        _ => None,
    }
}

fn value(i: &Decoded, operand: u32) -> Option<Value> {
    let width = match i.op_kind(operand) {
        OpKind::Immediate8 => Width::W8,
        OpKind::Immediate16 | OpKind::Immediate8to16 => Width::W16,
        OpKind::Immediate32 | OpKind::Immediate8to32 => Width::W32,
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => Width::W64,
        _ => {
            return Some(Value::Read {
                location: location(i, operand)?,
            });
        }
    };
    Some(Value::Immediate {
        width,
        bits: i.try_immediate(operand).ok()? & width.mask(),
    })
}

fn address(i: &Decoded) -> Option<Address> {
    let base = i.memory_base();
    let index = i.memory_index();
    let size_register = if base != Reg::None { base } else { index };
    let width = match size_register.size() {
        0 if i.memory_displ_size() == 4 => AddressWidth::W32,
        0 | 8 => AddressWidth::W64,
        4 => AddressWidth::W32,
        _ => return None,
    };
    if i.is_ip_rel_memory_operand() {
        return Some(Address {
            width,
            base: None,
            index: None,
            scale: 1,
            displacement: i.ip_rel_memory_address(),
        });
    }
    let base = if base == Reg::None {
        None
    } else {
        Some(register(base)?.parent)
    };
    let index = if index == Reg::None {
        None
    } else {
        Some(register(index)?.parent)
    };
    Some(Address {
        width,
        base,
        index,
        scale: if index.is_some() {
            i.memory_index_scale() as u8
        } else {
            1
        },
        displacement: i.memory_displacement64(),
    })
}

fn register(reg: Reg) -> Option<Register> {
    let parent = match reg.full_register() {
        Reg::RAX => Gpr::Rax,
        Reg::RCX => Gpr::Rcx,
        Reg::RDX => Gpr::Rdx,
        Reg::RBX => Gpr::Rbx,
        Reg::RSP => Gpr::Rsp,
        Reg::RBP => Gpr::Rbp,
        Reg::RSI => Gpr::Rsi,
        Reg::RDI => Gpr::Rdi,
        Reg::R8 => Gpr::R8,
        Reg::R9 => Gpr::R9,
        Reg::R10 => Gpr::R10,
        Reg::R11 => Gpr::R11,
        Reg::R12 => Gpr::R12,
        Reg::R13 => Gpr::R13,
        Reg::R14 => Gpr::R14,
        Reg::R15 => Gpr::R15,
        _ => return None,
    };
    let part = match reg.size() {
        1 if matches!(reg, Reg::AH | Reg::BH | Reg::CH | Reg::DH) => RegisterPart::High8,
        1 => RegisterPart::Low8,
        2 => RegisterPart::Low16,
        4 => RegisterPart::Low32,
        8 => RegisterPart::Full64,
        _ => return None,
    };
    Some(Register { parent, part })
}

fn condition(code: ConditionCode) -> Option<Condition> {
    Some(match code {
        ConditionCode::o => Condition::Overflow,
        ConditionCode::no => Condition::NoOverflow,
        ConditionCode::b => Condition::Below,
        ConditionCode::ae => Condition::AboveOrEqual,
        ConditionCode::e => Condition::Equal,
        ConditionCode::ne => Condition::NotEqual,
        ConditionCode::be => Condition::BelowOrEqual,
        ConditionCode::a => Condition::Above,
        ConditionCode::s => Condition::Sign,
        ConditionCode::ns => Condition::NoSign,
        ConditionCode::p => Condition::Parity,
        ConditionCode::np => Condition::NoParity,
        ConditionCode::l => Condition::Less,
        ConditionCode::ge => Condition::GreaterOrEqual,
        ConditionCode::le => Condition::LessOrEqual,
        ConditionCode::g => Condition::Greater,
        ConditionCode::None => return None,
    })
}
