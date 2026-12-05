.data

; MSVC references this marker for float and double signatures. Replay links
; without the CRT and the return helpers only transfer raw bits.
PUBLIC _fltused
_fltused DWORD 0

.code

; The wrappers pass mapped native addresses for MXCSR memory operands.
PUBLIC aletheia_rt_load_mxcsr
aletheia_rt_load_mxcsr PROC
    ldmxcsr dword ptr [rcx]
    ret
aletheia_rt_load_mxcsr ENDP

PUBLIC aletheia_rt_store_mxcsr
aletheia_rt_store_mxcsr PROC
    stmxcsr dword ptr [rcx]
    ret
aletheia_rt_store_mxcsr ENDP

; RCX is the 32-byte result, RDX the left operand, R8 the right operand.
; All three point to C scratch arrays. An input may alias the result.
packed_binary MACRO symbol, instruction, reg, width
PUBLIC symbol
symbol PROC
    vmovdqu reg, width PTR [rdx]
    instruction reg, reg, width PTR [r8]
    vmovdqu ymmword ptr [rcx], ymm0
    vzeroupper
    ret
symbol ENDP
ENDM

binary_forms MACRO name, instruction
    packed_binary aletheia_avx_&name&128, instruction, xmm0, XMMWORD
    packed_binary aletheia_avx_&name&256, instruction, ymm0, YMMWORD
ENDM

binary_forms add_ps, vaddps
binary_forms add_pd, vaddpd
binary_forms sub_ps, vsubps
binary_forms sub_pd, vsubpd
binary_forms mul_ps, vmulps
binary_forms mul_pd, vmulpd
binary_forms div_ps, vdivps
binary_forms div_pd, vdivpd
binary_forms min_ps, vminps
binary_forms min_pd, vminpd
binary_forms max_ps, vmaxps
binary_forms max_pd, vmaxpd

packed_unary MACRO symbol, instruction, reg, width
PUBLIC symbol
symbol PROC
    instruction reg, width PTR [rdx]
    vmovdqu ymmword ptr [rcx], ymm0
    vzeroupper
    ret
symbol ENDP
ENDM

packed_unary aletheia_avx_sqrt_ps128, vsqrtps, xmm0, XMMWORD
packed_unary aletheia_avx_sqrt_pd128, vsqrtpd, xmm0, XMMWORD
packed_unary aletheia_avx_sqrt_ps256, vsqrtps, ymm0, YMMWORD
packed_unary aletheia_avx_sqrt_pd256, vsqrtpd, ymm0, YMMWORD
packed_unary aletheia_avx_rcp_ps128, vrcpps, xmm0, XMMWORD
packed_unary aletheia_avx_rcp_ps256, vrcpps, ymm0, YMMWORD
packed_unary aletheia_avx_rsqrt_ps128, vrsqrtps, xmm0, XMMWORD
packed_unary aletheia_avx_rsqrt_ps256, vrsqrtps, ymm0, YMMWORD

; Conversion encodings can read and write different widths. The memory
; operand here is local scratch, after the original address has been read.
packed_unary aletheia_vcvtdq2ps128, vcvtdq2ps, xmm0, XMMWORD
packed_unary aletheia_vcvtdq2ps256, vcvtdq2ps, ymm0, YMMWORD
packed_unary aletheia_vcvtdq2pd128, vcvtdq2pd, xmm0, QWORD
packed_unary aletheia_vcvtdq2pd256, vcvtdq2pd, ymm0, XMMWORD
packed_unary aletheia_vcvtps2pd128, vcvtps2pd, xmm0, QWORD
packed_unary aletheia_vcvtps2pd256, vcvtps2pd, ymm0, XMMWORD
packed_unary aletheia_vcvtpd2ps128, vcvtpd2ps, xmm0, XMMWORD
packed_unary aletheia_vcvtpd2ps256, vcvtpd2ps, xmm0, YMMWORD
packed_unary aletheia_vcvtps2dq128, vcvtps2dq, xmm0, XMMWORD
packed_unary aletheia_vcvtps2dq256, vcvtps2dq, ymm0, YMMWORD
packed_unary aletheia_vcvttps2dq128, vcvttps2dq, xmm0, XMMWORD
packed_unary aletheia_vcvttps2dq256, vcvttps2dq, ymm0, YMMWORD
packed_unary aletheia_vcvtpd2dq128, vcvtpd2dq, xmm0, XMMWORD
packed_unary aletheia_vcvtpd2dq256, vcvtpd2dq, xmm0, YMMWORD
packed_unary aletheia_vcvttpd2dq128, vcvttpd2dq, xmm0, XMMWORD
packed_unary aletheia_vcvttpd2dq256, vcvttpd2dq, xmm0, YMMWORD
packed_unary aletheia_vcvtph2ps128, vcvtph2ps, xmm0, QWORD
packed_unary aletheia_vcvtph2ps256, vcvtph2ps, ymm0, XMMWORD

; RCX points to the result buffer or to the mapped destination operand.
; Preserving the memory form keeps destination faults ahead of FP exceptions.
narrow_f16 MACRO symbol, source, width, destination, register_result
    LOCAL entries, done, invalid
PUBLIC symbol
symbol PROC
    cmp r8d, 4
    ja invalid
    vmovdqu source, width PTR [rdx]
    lea rax, entries
    shl r8d, 4
    add rax, r8
    jmp rax

    ALIGN 16
entries:
    FOR rounding, <0,1,2,3,4>
        LOCAL slot
slot:
        vcvtps2ph destination, source, rounding
        jmp done
        ALIGN 16
        .ERRNZ ($ - slot - 16)
    ENDM
done:
    IF register_result
        vmovdqu ymmword ptr [rcx], ymm0
    ENDIF
    vzeroupper
    ret
invalid:
    ud2
symbol ENDP
ENDM

narrow_f16 aletheia_vcvtps2ph128, xmm0, XMMWORD, xmm0, 1
narrow_f16 aletheia_vcvtps2ph256, ymm0, YMMWORD, xmm0, 1
narrow_f16 aletheia_rt_store_f16_128, xmm0, XMMWORD, <qword ptr [rcx]>, 0
narrow_f16 aletheia_rt_store_f16_256, ymm0, YMMWORD, <xmmword ptr [rcx]>, 0

legacy_convert MACRO symbol, instruction, load, width
PUBLIC symbol
symbol PROC
    load xmm0, width PTR [rdx]
    instruction xmm0, xmm0
    movdqu xmmword ptr [rcx], xmm0
    ret
symbol ENDP
ENDM

legacy_convert aletheia_cvtdq2ps, cvtdq2ps, movdqu, XMMWORD
legacy_convert aletheia_cvtdq2pd, cvtdq2pd, movq, QWORD
legacy_convert aletheia_cvtps2pd, cvtps2pd, movq, QWORD
legacy_convert aletheia_cvtpd2ps, cvtpd2ps, movdqu, XMMWORD
legacy_convert aletheia_cvtps2dq, cvtps2dq, movdqu, XMMWORD
legacy_convert aletheia_cvttps2dq, cvttps2dq, movdqu, XMMWORD
legacy_convert aletheia_cvtpd2dq, cvtpd2dq, movdqu, XMMWORD
legacy_convert aletheia_cvttpd2dq, cvttpd2dq, movdqu, XMMWORD

; RDX holds the merge operand. The right operand at R8 contributes only its
; scalar lane, including for square root. The VEX result clears high YMM.
scalar_float MACRO symbol, instruction, width
PUBLIC symbol
symbol PROC
    vmovdqu xmm0, xmmword ptr [rdx]
    instruction xmm0, xmm0, width PTR [r8]
    vmovdqu ymmword ptr [rcx], ymm0
    vzeroupper
    ret
symbol ENDP
ENDM

scalar_float aletheia_avx_add_ss, vaddss, DWORD
scalar_float aletheia_avx_add_sd, vaddsd, QWORD
scalar_float aletheia_avx_sub_ss, vsubss, DWORD
scalar_float aletheia_avx_sub_sd, vsubsd, QWORD
scalar_float aletheia_avx_mul_ss, vmulss, DWORD
scalar_float aletheia_avx_mul_sd, vmulsd, QWORD
scalar_float aletheia_avx_div_ss, vdivss, DWORD
scalar_float aletheia_avx_div_sd, vdivsd, QWORD
scalar_float aletheia_avx_min_ss, vminss, DWORD
scalar_float aletheia_avx_min_sd, vminsd, QWORD
scalar_float aletheia_avx_max_ss, vmaxss, DWORD
scalar_float aletheia_avx_max_sd, vmaxsd, QWORD
scalar_float aletheia_avx_sqrt_ss, vsqrtss, DWORD
scalar_float aletheia_avx_sqrt_sd, vsqrtsd, QWORD
scalar_float aletheia_avx_rcp_ss, vrcpss, DWORD
scalar_float aletheia_avx_rsqrt_ss, vrsqrtss, DWORD

; Legacy register writes preserve the modeled upper YMM half.
legacy_scalar_float MACRO symbol, instruction, width
PUBLIC symbol
symbol PROC
    movdqu xmm0, xmmword ptr [rdx]
    instruction xmm0, width PTR [r8]
    movdqu xmmword ptr [rcx], xmm0
    ret
symbol ENDP
ENDM

legacy_scalar_float aletheia_sse_add_ss, addss, DWORD
legacy_scalar_float aletheia_sse_add_sd, addsd, QWORD
legacy_scalar_float aletheia_sse_sub_ss, subss, DWORD
legacy_scalar_float aletheia_sse_sub_sd, subsd, QWORD
legacy_scalar_float aletheia_sse_mul_ss, mulss, DWORD
legacy_scalar_float aletheia_sse_mul_sd, mulsd, QWORD
legacy_scalar_float aletheia_sse_div_ss, divss, DWORD
legacy_scalar_float aletheia_sse_div_sd, divsd, QWORD
legacy_scalar_float aletheia_sse_min_ss, minss, DWORD
legacy_scalar_float aletheia_sse_min_sd, minsd, QWORD
legacy_scalar_float aletheia_sse_max_ss, maxss, DWORD
legacy_scalar_float aletheia_sse_max_sd, maxsd, QWORD
legacy_scalar_float aletheia_sse_sqrt_ss, sqrtss, DWORD
legacy_scalar_float aletheia_sse_sqrt_sd, sqrtsd, QWORD
legacy_scalar_float aletheia_cvtss2sd, cvtss2sd, DWORD
legacy_scalar_float aletheia_cvtsd2ss, cvtsd2ss, QWORD
scalar_float aletheia_vcvtss2sd, vcvtss2sd, DWORD
scalar_float aletheia_vcvtsd2ss, vcvtsd2ss, QWORD

signed_to_scalar MACRO symbol, instruction, source
PUBLIC symbol
symbol PROC
    movdqu xmm0, xmmword ptr [rcx]
    instruction xmm0, source
    movdqu xmmword ptr [rcx], xmm0
    ret
symbol ENDP
ENDM

signed_to_scalar aletheia_cvtsi32ss, cvtsi2ss, edx
signed_to_scalar aletheia_cvtsi64ss, cvtsi2ss, rdx
signed_to_scalar aletheia_cvtsi32sd, cvtsi2sd, edx
signed_to_scalar aletheia_cvtsi64sd, cvtsi2sd, rdx

scalar_to_signed MACRO symbol, instruction, result, width
PUBLIC symbol
symbol PROC
    instruction result, width PTR [rcx]
    ret
symbol ENDP
ENDM

scalar_to_signed aletheia_cvtss2si32, cvtss2si, eax, DWORD
scalar_to_signed aletheia_cvtss2si64, cvtss2si, rax, DWORD
scalar_to_signed aletheia_cvttss2si32, cvttss2si, eax, DWORD
scalar_to_signed aletheia_cvttss2si64, cvttss2si, rax, DWORD
scalar_to_signed aletheia_cvtsd2si32, cvtsd2si, eax, QWORD
scalar_to_signed aletheia_cvtsd2si64, cvtsd2si, rax, QWORD
scalar_to_signed aletheia_cvttsd2si32, cvttsd2si, eax, QWORD
scalar_to_signed aletheia_cvttsd2si64, cvttsd2si, rax, QWORD

; The helper name fixes EVEX rounding and SAE before compilation. Use the
; original integer width and merge XMM. The EVEX write clears the upper YMM.
unsigned_to_scalar MACRO symbol, instruction, source, control
PUBLIC symbol
symbol PROC
    vmovdqu xmm0, xmmword ptr [rdx]
    IFB <control>
        instruction xmm0, xmm0, source
    ELSE
        instruction xmm0, xmm0, source{control}
    ENDIF
    vmovdqu ymmword ptr [rcx], ymm0
    ret
symbol ENDP
ENDM

embedded_uint_to_scalar MACRO symbol, instruction, source
    unsigned_to_scalar symbol&_rn, instruction, source, rn-sae
    unsigned_to_scalar symbol&_rd, instruction, source, rd-sae
    unsigned_to_scalar symbol&_ru, instruction, source, ru-sae
    unsigned_to_scalar symbol&_rz, instruction, source, rz-sae
ENDM

unsigned_to_scalar aletheia_vcvtusi2ss_u32, vcvtusi2ss, r8d
unsigned_to_scalar aletheia_vcvtusi2ss_u64, vcvtusi2ss, r8
unsigned_to_scalar aletheia_vcvtusi2sd_u32, vcvtusi2sd, r8d
unsigned_to_scalar aletheia_vcvtusi2sd_u64, vcvtusi2sd, r8
embedded_uint_to_scalar aletheia_vcvtusi2ss_u32, vcvtusi2ss, r8d
embedded_uint_to_scalar aletheia_vcvtusi2ss_u64, vcvtusi2ss, r8
embedded_uint_to_scalar aletheia_vcvtusi2sd_u64, vcvtusi2sd, r8

scalar_to_unsigned MACRO symbol, instruction, result, load, width, control
PUBLIC symbol
symbol PROC
    IFB <control>
        instruction result, width PTR [rcx]
    ELSE
        load xmm0, width PTR [rcx]
        instruction result, xmm0{control}
    ENDIF
    ret
symbol ENDP
ENDM

rounded_scalar_to_uint MACRO symbol, instruction, result, load, width
    scalar_to_unsigned symbol, instruction, result, load, width
    scalar_to_unsigned symbol&_rn, instruction, result, load, width, rn-sae
    scalar_to_unsigned symbol&_rd, instruction, result, load, width, rd-sae
    scalar_to_unsigned symbol&_ru, instruction, result, load, width, ru-sae
    scalar_to_unsigned symbol&_rz, instruction, result, load, width, rz-sae
ENDM

truncated_scalar_to_uint MACRO symbol, instruction, result, load, width
    scalar_to_unsigned symbol, instruction, result, load, width
    scalar_to_unsigned symbol&_sae, instruction, result, load, width, sae
ENDM

rounded_scalar_to_uint aletheia_vcvtss2usi_u32, vcvtss2usi, eax, movss, DWORD
rounded_scalar_to_uint aletheia_vcvtss2usi_u64, vcvtss2usi, rax, movss, DWORD
rounded_scalar_to_uint aletheia_vcvtsd2usi_u32, vcvtsd2usi, eax, movsd, QWORD
rounded_scalar_to_uint aletheia_vcvtsd2usi_u64, vcvtsd2usi, rax, movsd, QWORD
truncated_scalar_to_uint aletheia_vcvttss2usi_u32, vcvttss2usi, eax, movss, DWORD
truncated_scalar_to_uint aletheia_vcvttss2usi_u64, vcvttss2usi, rax, movss, DWORD
truncated_scalar_to_uint aletheia_vcvttsd2usi_u32, vcvttsd2usi, eax, movsd, QWORD
truncated_scalar_to_uint aletheia_vcvttsd2usi_u64, vcvttsd2usi, rax, movsd, QWORD

; Return CF, PF and ZF in bits 0, 1 and 2. Record every flag before
; the integer packing instructions can change any of them.
scalar_compare MACRO symbol, instruction, load, width
PUBLIC symbol
symbol PROC
    load xmm0, width PTR [rcx]
    instruction xmm0, width PTR [rdx]
    setc al
    setp ah
    setz dl
    movzx ecx, ah
    movzx edx, dl
    movzx eax, al
    lea eax, [rax + rcx*2]
    lea eax, [rax + rdx*4]
    ret
symbol ENDP
ENDM

scalar_compare aletheia_comiss, comiss, movss, DWORD
scalar_compare aletheia_ucomiss, ucomiss, movss, DWORD
scalar_compare aletheia_comisd, comisd, movsd, QWORD
scalar_compare aletheia_ucomisd, ucomisd, movsd, QWORD

; RCX is the old destination and result, RDX is encoded operand two, and
; R8 is encoded operand three. The original memory operand was already read
; at its own address. Aliases are safe because every input is read first.
fused_float MACRO symbol, instruction, dest, second, width, rhs_width
PUBLIC symbol
symbol PROC
    vmovdqu dest, width PTR [rcx]
    vmovdqu second, width PTR [rdx]
    instruction dest, second, rhs_width PTR [r8]
    vmovdqu ymmword ptr [rcx], ymm0
    vzeroupper
    ret
symbol ENDP
ENDM

fused_packed MACRO instruction
    fused_float aletheia_&instruction&128, instruction, xmm0, xmm1, XMMWORD, XMMWORD
    fused_float aletheia_&instruction&256, instruction, ymm0, ymm1, YMMWORD, YMMWORD
ENDM

fused_family MACRO instruction, scalar_allowed
    IF scalar_allowed
        fused_float aletheia_&instruction&ss, instruction&ss, xmm0, xmm1, XMMWORD, DWORD
        fused_float aletheia_&instruction&sd, instruction&sd, xmm0, xmm1, XMMWORD, QWORD
    ENDIF
    fused_packed instruction&ps
    fused_packed instruction&pd
ENDM

fused_family vfmadd132, 1
fused_family vfmadd213, 1
fused_family vfmadd231, 1
fused_family vfmsub132, 1
fused_family vfmsub213, 1
fused_family vfmsub231, 1
fused_family vfnmadd132, 1
fused_family vfnmadd213, 1
fused_family vfnmadd231, 1
fused_family vfnmsub132, 1
fused_family vfnmsub213, 1
fused_family vfnmsub231, 1
fused_family vfmaddsub132, 0
fused_family vfmaddsub213, 0
fused_family vfmaddsub231, 0
fused_family vfmsubadd132, 0
fused_family vfmsubadd213, 0
fused_family vfmsubadd231, 0

; SSE estimates preserve the destination's upper YMM half in the C scratch
; array. Scalar forms also preserve bytes 4 through 15 from the old XMM.
legacy_estimate MACRO symbol, instruction, scalar
PUBLIC symbol
symbol PROC
    movdqu xmm0, xmmword ptr [rdx]
    IF scalar
        instruction xmm0, dword ptr [r8]
    ELSE
        instruction xmm0, xmm0
    ENDIF
    movdqu xmmword ptr [rcx], xmm0
    ret
symbol ENDP
ENDM

legacy_estimate aletheia_rcp_ss, rcpss, 1
legacy_estimate aletheia_rsqrt_ss, rsqrtss, 1
legacy_estimate aletheia_rcp_ps128, rcpps, 0
legacy_estimate aletheia_rsqrt_ps128, rsqrtps, 0

; Move the bit pattern into the Win64 scalar result register without FP
; arithmetic or a numeric conversion, including for signaling NaNs.
PUBLIC aletheia_f32_from_bits
aletheia_f32_from_bits PROC
    movd xmm0, ecx
    ret
aletheia_f32_from_bits ENDP

PUBLIC aletheia_f64_from_bits
aletheia_f64_from_bits PROC
    movq xmm0, rcx
    ret
aletheia_f64_from_bits ENDP

PUBLIC aletheia_f32_to_bits
aletheia_f32_to_bits PROC
    movd eax, xmm0
    ret
aletheia_f32_to_bits ENDP

PUBLIC aletheia_f64_to_bits
aletheia_f64_to_bits PROC
    movq rax, xmm0
    ret
aletheia_f64_to_bits ENDP

; The predicate is encoded as an immediate in the instruction. Each checked
; dispatch slot is 16 bytes, including the branch to the shared result store.
mask_entry MACRO instruction, reg, rhs, avx, predicate, done
    LOCAL slot
slot:
    IF avx
        instruction reg, reg, rhs, predicate
    ELSE
        instruction reg, rhs, predicate
    ENDIF
    jmp done
    ALIGN 16
    .ERRNZ ($ - slot - 16)
ENDM

mask_compare MACRO symbol, instruction, reg, rhs, width, avx
    LOCAL entries, done, invalid
PUBLIC symbol
symbol PROC
    IF avx
        cmp r9d, 31
        ja invalid
        vmovdqu reg, width PTR [rdx]
        vmovdqu rhs, width PTR [r8]
    ELSE
        cmp r9d, 7
        ja invalid
        movdqu reg, xmmword ptr [rdx]
        movdqu rhs, xmmword ptr [r8]
    ENDIF
    lea rax, entries
    shl r9d, 4
    add rax, r9
    jmp rax

    ALIGN 16
entries:
    FOR predicate, <0,1,2,3,4,5,6,7>
        mask_entry instruction, reg, rhs, avx, predicate, done
    ENDM
    IF avx
        FOR predicate, <8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31>
            mask_entry instruction, reg, rhs, avx, predicate, done
        ENDM
    ENDIF
done:
    IF avx
        vmovdqu ymmword ptr [rcx], ymm0
        vzeroupper
    ELSE
        ; Legacy writes leave the upper 128 bits in the destination array.
        movdqu xmmword ptr [rcx], xmm0
    ENDIF
    ret
invalid:
    ud2
symbol ENDP
ENDM

mask_compare aletheia_cmp_mask_ss, cmpss, xmm0, xmm1, XMMWORD, 0
mask_compare aletheia_cmp_mask_sd, cmpsd, xmm0, xmm1, XMMWORD, 0
mask_compare aletheia_cmp_mask_ps128, cmpps, xmm0, xmm1, XMMWORD, 0
mask_compare aletheia_cmp_mask_pd128, cmppd, xmm0, xmm1, XMMWORD, 0
mask_compare aletheia_vcmp_mask_ss, vcmpss, xmm0, xmm1, XMMWORD, 1
mask_compare aletheia_vcmp_mask_sd, vcmpsd, xmm0, xmm1, XMMWORD, 1
mask_compare aletheia_vcmp_mask_ps128, vcmpps, xmm0, xmm1, XMMWORD, 1
mask_compare aletheia_vcmp_mask_pd128, vcmppd, xmm0, xmm1, XMMWORD, 1
mask_compare aletheia_vcmp_mask_ps256, vcmpps, ymm0, ymm1, YMMWORD, 1
mask_compare aletheia_vcmp_mask_pd256, vcmppd, ymm0, ymm1, YMMWORD, 1

END
