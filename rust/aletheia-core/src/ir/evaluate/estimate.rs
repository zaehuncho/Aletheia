//! Portable special cases and opt-in host SIMD estimates.

use super::{FloatEstimate, VectorWidth, YMM_BYTES};

pub(super) fn portable(
    operation: FloatEstimate,
    input: [u8; YMM_BYTES],
    vector_width: Option<VectorWidth>,
) -> Result<[u8; YMM_BYTES], u8> {
    let bytes = usize::from(vector_width.map_or(4, VectorWidth::bytes));
    let mut result = [0; YMM_BYTES];
    let (input_lanes, _) = input[..bytes].as_chunks::<4>();
    let (output_lanes, _) = result[..bytes].as_chunks_mut::<4>();
    for (lane, (&input, output)) in input_lanes.iter().zip(output_lanes).enumerate() {
        let bits = u32::from_le_bytes(input);
        let value = portable_lane(operation, bits).ok_or(lane as u8)?;
        *output = value.to_le_bytes();
    }
    Ok(result)
}

fn portable_lane(operation: FloatEstimate, bits: u32) -> Option<u32> {
    const SIGN: u32 = 0x8000_0000;
    const INFINITY: u32 = 0x7f80_0000;
    const QUIET: u32 = 0x0040_0000;
    const MIN_NORMAL: u32 = 0x0080_0000;
    // (1 + 1.5 * 2^-12) * 2^126. Even the upper relative-error bound
    // for the reciprocal of a larger magnitude falls below MIN_NORMAL.
    const RECIPROCAL_FLUSH_BOUND: u32 = 0x7e80_0c00;

    let sign = bits & SIGN;
    let magnitude = bits & !SIGN;
    if magnitude < MIN_NORMAL {
        return Some(sign | INFINITY);
    }
    if magnitude > INFINITY {
        return Some(bits | QUIET);
    }
    match operation {
        FloatEstimate::Reciprocal if magnitude > RECIPROCAL_FLUSH_BOUND => Some(sign),
        FloatEstimate::ReciprocalSquareRoot if sign != 0 => Some(SIGN | INFINITY | QUIET),
        FloatEstimate::ReciprocalSquareRoot if magnitude == INFINITY => Some(0),
        _ => None,
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) fn host(
    operation: FloatEstimate,
    input: [u8; YMM_BYTES],
    vector_width: Option<VectorWidth>,
    vex: bool,
) -> Option<[u8; YMM_BYTES]> {
    use FloatEstimate::{Reciprocal, ReciprocalSquareRoot};
    use VectorWidth::{W128, W256};
    use std::arch::asm;

    if vex && !std::arch::is_x86_feature_detected!("avx") {
        return None;
    }
    let mut result = [0; YMM_BYTES];
    macro_rules! estimate {
        ($move:literal, $register:literal, $instruction:literal $(, $cleanup:literal)?) => {
            asm!(
                concat!($move, " ", $register, ", [{input}]"),
                $instruction,
                concat!($move, " [{output}], ", $register),
                $($cleanup,)?
                input = in(reg) input.as_ptr(),
                output = in(reg) result.as_mut_ptr(),
                out("xmm0") _,
                options(nostack, preserves_flags),
            )
        };
    }
    // SAFETY: both arrays cover the unaligned transfers. SSE is part of the
    // x86-64 baseline and the VEX cases above require usable AVX. XMM0 and
    // YMM0 alias the same clobbered register. These instructions raise no FP
    // exceptions and leave CPU flags and MXCSR untouched.
    unsafe {
        match (operation, vector_width, vex) {
            (Reciprocal, None, false) => estimate!("movups", "xmm0", "rcpss xmm0, xmm0"),
            (ReciprocalSquareRoot, None, false) => {
                estimate!("movups", "xmm0", "rsqrtss xmm0, xmm0")
            }
            (Reciprocal, None, true) => estimate!("vmovups", "xmm0", "vrcpss xmm0, xmm0, xmm0"),
            (ReciprocalSquareRoot, None, true) => {
                estimate!("vmovups", "xmm0", "vrsqrtss xmm0, xmm0, xmm0")
            }
            (Reciprocal, Some(W128), false) => estimate!("movups", "xmm0", "rcpps xmm0, xmm0"),
            (ReciprocalSquareRoot, Some(W128), false) => {
                estimate!("movups", "xmm0", "rsqrtps xmm0, xmm0")
            }
            (Reciprocal, Some(W128), true) => estimate!("vmovups", "xmm0", "vrcpps xmm0, xmm0"),
            (ReciprocalSquareRoot, Some(W128), true) => {
                estimate!("vmovups", "xmm0", "vrsqrtps xmm0, xmm0")
            }
            (Reciprocal, Some(W256), true) => estimate!(
                "vmovups",
                "ymm0",
                "vrcpps ymm0, ymm0",
                "vxorps xmm0, xmm0, xmm0"
            ),
            (ReciprocalSquareRoot, Some(W256), true) => estimate!(
                "vmovups",
                "ymm0",
                "vrsqrtps ymm0, ymm0",
                "vxorps xmm0, xmm0, xmm0"
            ),
            (_, Some(W256), false) => return None,
        }
    }
    Some(result)
}

#[cfg(not(target_arch = "x86_64"))]
pub(super) fn host(
    _operation: FloatEstimate,
    _input: [u8; YMM_BYTES],
    _vector_width: Option<VectorWidth>,
    _vex: bool,
) -> Option<[u8; YMM_BYTES]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reciprocal_flushes_only_when_the_error_bound_guarantees_a_tiny_result() {
        assert_eq!(portable_lane(FloatEstimate::Reciprocal, 0x7e80_0c00), None);
        assert_eq!(
            portable_lane(FloatEstimate::Reciprocal, 0x7e80_0c01),
            Some(0)
        );
        assert_eq!(
            portable_lane(FloatEstimate::Reciprocal, 0xfe80_0c01),
            Some(0x8000_0000)
        );
    }
}
