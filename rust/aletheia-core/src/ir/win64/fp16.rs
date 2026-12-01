use super::*;

pub(super) fn integer_conversion(i: &Decoded) -> Option<Operation> {
    scalar_integer(i).or_else(|| packed_integer(i))
}

fn scalar_integer(i: &Decoded) -> Option<Operation> {
    use Code::*;
    let (signed, truncate) = match i.code() {
        EVEX_Vcvtsi2sh_xmm_xmm_rm32_er
        | EVEX_Vcvtsi2sh_xmm_xmm_rm64_er
        | EVEX_Vcvtusi2sh_xmm_xmm_rm32_er
        | EVEX_Vcvtusi2sh_xmm_xmm_rm64_er => {
            return Some(Operation::IntegerToHalf {
                destination: xmm_register(i.op0_register())?,
                merge: xmm_register(i.op1_register())?,
                source: location(i, 2)?,
                signed: i.mnemonic() == Mnemonic::Vcvtsi2sh,
                rounding: embedded_rounding(i),
            });
        }
        EVEX_Vcvtsh2si_r32_xmmm16_er | EVEX_Vcvtsh2si_r64_xmmm16_er => (true, false),
        EVEX_Vcvtsh2usi_r32_xmmm16_er | EVEX_Vcvtsh2usi_r64_xmmm16_er => (false, false),
        EVEX_Vcvttsh2si_r32_xmmm16_sae | EVEX_Vcvttsh2si_r64_xmmm16_sae => (true, true),
        EVEX_Vcvttsh2usi_r32_xmmm16_sae | EVEX_Vcvttsh2usi_r64_xmmm16_sae => (false, true),
        _ => return None,
    };
    Some(Operation::HalfToInteger {
        destination: register(i.op0_register())?,
        source: scalar_location(i, 1)?,
        signed,
        rounding: integer_rounding(i, truncate),
    })
}

fn packed_integer(i: &Decoded) -> Option<Operation> {
    use {Code::*, Width::*};
    // The wider operand determines VL. Narrow destinations can use the
    // same XMM register class for different lane counts.
    let (integer_width, lanes) = match i.code() {
        EVEX_Vcvtw2ph_xmm_k1z_xmmm128b16
        | EVEX_Vcvtuw2ph_xmm_k1z_xmmm128b16
        | EVEX_Vcvtph2w_xmm_k1z_xmmm128b16
        | EVEX_Vcvtph2uw_xmm_k1z_xmmm128b16
        | EVEX_Vcvttph2w_xmm_k1z_xmmm128b16
        | EVEX_Vcvttph2uw_xmm_k1z_xmmm128b16 => (W16, 8),
        EVEX_Vcvtw2ph_ymm_k1z_ymmm256b16
        | EVEX_Vcvtuw2ph_ymm_k1z_ymmm256b16
        | EVEX_Vcvtph2w_ymm_k1z_ymmm256b16
        | EVEX_Vcvtph2uw_ymm_k1z_ymmm256b16
        | EVEX_Vcvttph2w_ymm_k1z_ymmm256b16
        | EVEX_Vcvttph2uw_ymm_k1z_ymmm256b16 => (W16, 16),
        EVEX_Vcvtw2ph_zmm_k1z_zmmm512b16_er
        | EVEX_Vcvtuw2ph_zmm_k1z_zmmm512b16_er
        | EVEX_Vcvtph2w_zmm_k1z_zmmm512b16_er
        | EVEX_Vcvtph2uw_zmm_k1z_zmmm512b16_er
        | EVEX_Vcvttph2w_zmm_k1z_zmmm512b16_sae
        | EVEX_Vcvttph2uw_zmm_k1z_zmmm512b16_sae => (W16, 32),
        EVEX_Vcvtdq2ph_xmm_k1z_xmmm128b32
        | EVEX_Vcvtudq2ph_xmm_k1z_xmmm128b32
        | EVEX_Vcvtph2dq_xmm_k1z_xmmm64b16
        | EVEX_Vcvtph2udq_xmm_k1z_xmmm64b16
        | EVEX_Vcvttph2dq_xmm_k1z_xmmm64b16
        | EVEX_Vcvttph2udq_xmm_k1z_xmmm64b16 => (W32, 4),
        EVEX_Vcvtdq2ph_xmm_k1z_ymmm256b32
        | EVEX_Vcvtudq2ph_xmm_k1z_ymmm256b32
        | EVEX_Vcvtph2dq_ymm_k1z_xmmm128b16
        | EVEX_Vcvtph2udq_ymm_k1z_xmmm128b16
        | EVEX_Vcvttph2dq_ymm_k1z_xmmm128b16
        | EVEX_Vcvttph2udq_ymm_k1z_xmmm128b16 => (W32, 8),
        EVEX_Vcvtdq2ph_ymm_k1z_zmmm512b32_er
        | EVEX_Vcvtudq2ph_ymm_k1z_zmmm512b32_er
        | EVEX_Vcvtph2dq_zmm_k1z_ymmm256b16_er
        | EVEX_Vcvtph2udq_zmm_k1z_ymmm256b16_er
        | EVEX_Vcvttph2dq_zmm_k1z_ymmm256b16_sae
        | EVEX_Vcvttph2udq_zmm_k1z_ymmm256b16_sae => (W32, 16),
        EVEX_Vcvtqq2ph_xmm_k1z_xmmm128b64
        | EVEX_Vcvtuqq2ph_xmm_k1z_xmmm128b64
        | EVEX_Vcvtph2qq_xmm_k1z_xmmm32b16
        | EVEX_Vcvtph2uqq_xmm_k1z_xmmm32b16
        | EVEX_Vcvttph2qq_xmm_k1z_xmmm32b16
        | EVEX_Vcvttph2uqq_xmm_k1z_xmmm32b16 => (W64, 2),
        EVEX_Vcvtqq2ph_xmm_k1z_ymmm256b64
        | EVEX_Vcvtuqq2ph_xmm_k1z_ymmm256b64
        | EVEX_Vcvtph2qq_ymm_k1z_xmmm64b16
        | EVEX_Vcvtph2uqq_ymm_k1z_xmmm64b16
        | EVEX_Vcvttph2qq_ymm_k1z_xmmm64b16
        | EVEX_Vcvttph2uqq_ymm_k1z_xmmm64b16 => (W64, 4),
        EVEX_Vcvtqq2ph_xmm_k1z_zmmm512b64_er
        | EVEX_Vcvtuqq2ph_xmm_k1z_zmmm512b64_er
        | EVEX_Vcvtph2qq_zmm_k1z_xmmm128b16_er
        | EVEX_Vcvtph2uqq_zmm_k1z_xmmm128b16_er
        | EVEX_Vcvttph2qq_zmm_k1z_xmmm128b16_sae
        | EVEX_Vcvttph2uqq_zmm_k1z_xmmm128b16_sae => (W64, 8),
        _ => return None,
    };
    use Mnemonic::*;
    let (to_half, signed, truncate) = match i.mnemonic() {
        Vcvtw2ph | Vcvtdq2ph | Vcvtqq2ph => (true, true, false),
        Vcvtuw2ph | Vcvtudq2ph | Vcvtuqq2ph => (true, false, false),
        Vcvtph2w | Vcvtph2dq | Vcvtph2qq => (false, true, false),
        Vcvtph2uw | Vcvtph2udq | Vcvtph2uqq => (false, false, false),
        Vcvttph2w | Vcvttph2dq | Vcvttph2qq => (false, true, true),
        Vcvttph2uw | Vcvttph2udq | Vcvttph2uqq => (false, false, true),
        _ => return None,
    };
    let conversion = if to_half {
        PackedHalfConversion::ToHalf {
            integer_width,
            signed,
            rounding: embedded_rounding(i),
        }
    } else {
        PackedHalfConversion::ToInteger {
            integer_width,
            signed,
            rounding: integer_rounding(i, truncate),
        }
    };
    let (destination, source, mask) = evex::packed_operands(i, 1)?;
    Some(Operation::PackedHalfInteger {
        destination,
        source,
        conversion,
        lanes,
        mask,
        broadcast: i.is_broadcast(),
    })
}
