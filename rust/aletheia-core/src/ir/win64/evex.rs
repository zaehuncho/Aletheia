use super::*;

pub(super) fn move_mask(i: &Decoded) -> Option<Operation> {
    use Code::*;
    let width = match i.code() {
        VEX_Kmovb_kr_km8 | VEX_Kmovb_m8_kr | VEX_Kmovb_kr_r32 | VEX_Kmovb_r32_kr => Width::W8,
        VEX_Kmovw_kr_km16 | VEX_Kmovw_m16_kr | VEX_Kmovw_kr_r32 | VEX_Kmovw_r32_kr => Width::W16,
        VEX_Kmovd_kr_km32 | VEX_Kmovd_m32_kr | VEX_Kmovd_kr_r32 | VEX_Kmovd_r32_kr => Width::W32,
        VEX_Kmovq_kr_km64 | VEX_Kmovq_m64_kr | VEX_Kmovq_kr_r64 | VEX_Kmovq_r64_kr => Width::W64,
        _ => return None,
    };
    Some(Operation::MoveMask {
        destination: mask_location(i, 0)?,
        source: mask_location(i, 1)?,
        width,
    })
}

fn mask_location(i: &Decoded, operand: u32) -> Option<MaskLocation> {
    match i.op_kind(operand) {
        OpKind::Register => {
            let operand = i.op_register(operand);
            if operand.is_k() {
                Some(MaskLocation::Register {
                    register: mask_register(operand)?,
                })
            } else {
                Some(MaskLocation::Gpr {
                    register: register(operand)?,
                })
            }
        }
        OpKind::Memory if !matches!(i.memory_segment(), Reg::FS | Reg::GS) => {
            Some(MaskLocation::Memory {
                address: address(i)?,
            })
        }
        _ => None,
    }
}

fn mask_register(register: Reg) -> Option<MaskRegister> {
    if !register.is_k() {
        return None;
    }
    MaskRegister::ALL.get(register.number()).copied()
}

pub(super) fn fused(i: &Decoded, bytes: &[u8]) -> Option<Operation> {
    if i.encoding() != EncodingKind::EVEX {
        return None;
    }
    let prefix = bytes.iter().position(|&byte| byte == 0x62)?;
    let &[map, options, _, opcode] = bytes.get(prefix + 1..prefix + 5)? else {
        return None;
    };
    // Binary32 and binary64 FMA3 use EVEX.66.0F38. FP16 uses a different map.
    if map & 7 != 2 || options & 3 != 1 {
        return None;
    }
    let (order, operator, scalar) = fma_operation(opcode)?;
    if !i
        .cpuid_features()
        .iter()
        .any(|feature| matches!(feature, CpuidFeature::AVX512F | CpuidFeature::AVX512VL))
    {
        return None;
    }
    let (destination, third, mask) = packed_operands(i, 2)?;
    let second = vector_alias(i.op1_register())?;
    let element_width = if options & 0x80 == 0 {
        ScalarWidth::W32
    } else {
        ScalarWidth::W64
    };
    let register = i.op0_register();
    let lanes = if scalar {
        1
    } else {
        let bytes = if register.is_zmm() {
            64
        } else if register.is_ymm() {
            32
        } else {
            16
        };
        bytes / element_width.bytes()
    };
    Some(Operation::EvexFusedMultiplyAdd {
        destination,
        second,
        third,
        order,
        operator,
        element_width,
        lanes,
        mask,
        broadcast: i.is_broadcast(),
        rounding: embedded_rounding(i),
    })
}

pub(super) fn packed_unsigned(i: &Decoded) -> Option<Operation> {
    use {Code::*, ScalarWidth::*};
    // The encoded vector length describes the wider of the two operands.
    // For 128-bit forms that narrow, the XMM destination alone cannot give the lane count.
    let (input, output, lanes) = match i.code() {
        EVEX_Vcvtudq2ps_xmm_k1z_xmmm128b32
        | EVEX_Vcvtps2udq_xmm_k1z_xmmm128b32
        | EVEX_Vcvttps2udq_xmm_k1z_xmmm128b32 => (W32, W32, 4),
        EVEX_Vcvtudq2ps_ymm_k1z_ymmm256b32
        | EVEX_Vcvtps2udq_ymm_k1z_ymmm256b32
        | EVEX_Vcvttps2udq_ymm_k1z_ymmm256b32 => (W32, W32, 8),
        EVEX_Vcvtudq2ps_zmm_k1z_zmmm512b32_er
        | EVEX_Vcvtps2udq_zmm_k1z_zmmm512b32_er
        | EVEX_Vcvttps2udq_zmm_k1z_zmmm512b32_sae => (W32, W32, 16),
        EVEX_Vcvtudq2pd_xmm_k1z_xmmm64b32
        | EVEX_Vcvtps2uqq_xmm_k1z_xmmm64b32
        | EVEX_Vcvttps2uqq_xmm_k1z_xmmm64b32 => (W32, W64, 2),
        EVEX_Vcvtudq2pd_ymm_k1z_xmmm128b32
        | EVEX_Vcvtps2uqq_ymm_k1z_xmmm128b32
        | EVEX_Vcvttps2uqq_ymm_k1z_xmmm128b32 => (W32, W64, 4),
        EVEX_Vcvtudq2pd_zmm_k1z_ymmm256b32_er
        | EVEX_Vcvtps2uqq_zmm_k1z_ymmm256b32_er
        | EVEX_Vcvttps2uqq_zmm_k1z_ymmm256b32_sae => (W32, W64, 8),
        EVEX_Vcvtuqq2ps_xmm_k1z_xmmm128b64
        | EVEX_Vcvtpd2udq_xmm_k1z_xmmm128b64
        | EVEX_Vcvttpd2udq_xmm_k1z_xmmm128b64 => (W64, W32, 2),
        EVEX_Vcvtuqq2ps_xmm_k1z_ymmm256b64
        | EVEX_Vcvtpd2udq_xmm_k1z_ymmm256b64
        | EVEX_Vcvttpd2udq_xmm_k1z_ymmm256b64 => (W64, W32, 4),
        EVEX_Vcvtuqq2ps_ymm_k1z_zmmm512b64_er
        | EVEX_Vcvtpd2udq_ymm_k1z_zmmm512b64_er
        | EVEX_Vcvttpd2udq_ymm_k1z_zmmm512b64_sae => (W64, W32, 8),
        EVEX_Vcvtuqq2pd_xmm_k1z_xmmm128b64
        | EVEX_Vcvtpd2uqq_xmm_k1z_xmmm128b64
        | EVEX_Vcvttpd2uqq_xmm_k1z_xmmm128b64 => (W64, W64, 2),
        EVEX_Vcvtuqq2pd_ymm_k1z_ymmm256b64
        | EVEX_Vcvtpd2uqq_ymm_k1z_ymmm256b64
        | EVEX_Vcvttpd2uqq_ymm_k1z_ymmm256b64 => (W64, W64, 4),
        EVEX_Vcvtuqq2pd_zmm_k1z_zmmm512b64_er
        | EVEX_Vcvtpd2uqq_zmm_k1z_zmmm512b64_er
        | EVEX_Vcvttpd2uqq_zmm_k1z_zmmm512b64_sae => (W64, W64, 8),
        _ => return None,
    };
    let conversion = match i.mnemonic() {
        Mnemonic::Vcvtudq2pd => PackedUnsignedConversion::ToFloat {
            input,
            output,
            // This conversion is exact, including when the encoding sets EVEX.b.
            rounding: None,
        },
        Mnemonic::Vcvtudq2ps | Mnemonic::Vcvtuqq2ps | Mnemonic::Vcvtuqq2pd => {
            PackedUnsignedConversion::ToFloat {
                input,
                output,
                rounding: embedded_rounding(i),
            }
        }
        Mnemonic::Vcvttps2udq
        | Mnemonic::Vcvttps2uqq
        | Mnemonic::Vcvttpd2udq
        | Mnemonic::Vcvttpd2uqq => PackedUnsignedConversion::ToUnsigned {
            input,
            output,
            rounding: integer_rounding(i, true),
        },
        Mnemonic::Vcvtps2udq
        | Mnemonic::Vcvtps2uqq
        | Mnemonic::Vcvtpd2udq
        | Mnemonic::Vcvtpd2uqq => PackedUnsignedConversion::ToUnsigned {
            input,
            output,
            rounding: integer_rounding(i, false),
        },
        _ => return None,
    };
    let (destination, source, mask) = packed_operands(i, 1)?;
    Some(Operation::EvexPackedUnsigned {
        destination,
        source,
        conversion,
        lanes,
        mask,
        broadcast: i.is_broadcast(),
    })
}

pub(super) fn packed_operands(
    i: &Decoded,
    operand: u32,
) -> Option<(Xmm, PackedLocation, Option<VectorMask>)> {
    let destination = vector_alias(i.op0_register())?;
    let source = match i.op_kind(operand) {
        OpKind::Register => PackedLocation::Register {
            register: vector_alias(i.op_register(operand))?,
        },
        OpKind::Memory if !matches!(i.memory_segment(), Reg::FS | Reg::GS) => {
            PackedLocation::Memory {
                address: address(i)?,
            }
        }
        _ => return None,
    };
    let mask = match i.op_mask() {
        Reg::None => None,
        register => Some(VectorMask {
            register: mask_register(register)?,
            zeroing: i.zeroing_masking(),
        }),
    };
    Some((destination, source, mask))
}

fn vector_alias(register: Reg) -> Option<Xmm> {
    if !register.is_vector_register() {
        return None;
    }
    Xmm::ALL.get(register.number()).copied()
}
