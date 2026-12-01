.code

single_instruction MACRO symbol, instruction, operands:VARARG
PUBLIC symbol
symbol PROC
    instruction operands
    ret
symbol ENDP
ENDM

encoded_instruction MACRO symbol, bytes:VARARG
PUBLIC symbol
symbol PROC
    DB bytes
    ret
symbol ENDP
ENDM

vector_forms MACRO family, instruction, vl, dest, src, memory_size, element_size
    single_instruction family&vl&_reg, instruction, dest, src
    single_instruction family&vl&_mem, instruction, dest{k3}, memory_size PTR [rdx+64]
    single_instruction family&vl&_bcst, instruction, dest{k5}{z}, element_size BCST [rdx+64]
ENDM

rounding_forms MACRO family, instruction, dest, src
    single_instruction family&_rn, instruction, dest{k3}, src{rn-sae}
    single_instruction family&_rd, instruction, dest{k3}, src{rd-sae}
    single_instruction family&_ru, instruction, dest{k3}, src{ru-sae}
    single_instruction family&_rz, instruction, dest{k3}, src{rz-sae}
ENDM

; Equal-width conversions use the encoded vector length for both operands.
equal_width MACRO family, instruction, element_size
    vector_forms family, instruction, 128, xmm19, xmm30, XMMWORD, element_size
    vector_forms family, instruction, 256, ymm19, ymm30, YMMWORD, element_size
    vector_forms family, instruction, 512, zmm19, zmm30, ZMMWORD, element_size
ENDM

; Widening conversions read only the first half of the encoded vector length.
widen MACRO family, instruction
    vector_forms family, instruction, 128, xmm19, xmm30, QWORD, DWORD
    vector_forms family, instruction, 256, ymm19, xmm30, XMMWORD, DWORD
    vector_forms family, instruction, 512, zmm19, ymm30, YMMWORD, DWORD
ENDM

; Narrowing conversions clear everything above the converted doublewords.
narrow MACRO family, instruction, opcode_prefix, opcode
    vector_forms family, instruction, 128, xmm19, xmm30, XMMWORD, QWORD
    single_instruction family&256_reg, instruction, xmm19, ymm30
    single_instruction family&256_mem, instruction, xmm19{k3}, YMMWORD PTR [rdx+64]
    ; MASM infers VL128 from XMM destination and QWORD BCST. These VL256
    ; bytes were assembled with GNU as using the explicit {1to4} decorator.
    encoded_instruction family&256_bcst, 062h, 0E1h, opcode_prefix, 0BDh, opcode, 05Ah, 08h
    vector_forms family, instruction, 512, ymm19, zmm30, ZMMWORD, QWORD
ENDM

equal_width udq2ps, vcvtudq2ps, DWORD
widen udq2pd, vcvtudq2pd
narrow uqq2ps, vcvtuqq2ps, 0FFh, 07Ah
equal_width uqq2pd, vcvtuqq2pd, QWORD
equal_width ps2udq, vcvtps2udq, DWORD
widen ps2uqq, vcvtps2uqq
narrow pd2udq, vcvtpd2udq, 0FCh, 079h
equal_width pd2uqq, vcvtpd2uqq, QWORD
equal_width tps2udq, vcvttps2udq, DWORD
widen tps2uqq, vcvttps2uqq
narrow tpd2udq, vcvttpd2udq, 0FCh, 078h
equal_width tpd2uqq, vcvttpd2uqq, QWORD

rounding_forms udq2ps, vcvtudq2ps, zmm19, zmm30
rounding_forms uqq2ps, vcvtuqq2ps, ymm19, zmm30
rounding_forms uqq2pd, vcvtuqq2pd, zmm19, zmm30
rounding_forms ps2udq, vcvtps2udq, zmm19, zmm30
rounding_forms ps2uqq, vcvtps2uqq, zmm19, ymm30
rounding_forms pd2udq, vcvtpd2udq, ymm19, zmm30
rounding_forms pd2uqq, vcvtpd2uqq, zmm19, zmm30
single_instruction tps2udq_sae, vcvttps2udq, zmm19{k3}, zmm30{sae}
single_instruction tps2uqq_sae, vcvttps2uqq, zmm19{k3}, ymm30{sae}
single_instruction tpd2udq_sae, vcvttpd2udq, ymm19{k3}, zmm30{sae}
single_instruction tpd2uqq_sae, vcvttpd2uqq, zmm19{k3}, zmm30{sae}

mask_forms MACRO family, instruction, memory_size, gpr_source, gpr_dest
    single_instruction family&_kk, instruction, k7, k0
    single_instruction family&_km, instruction, k7, memory_size PTR [rdx+3]
    single_instruction family&_mk, instruction, memory_size PTR [rdx+3], k0
    single_instruction family&_kg, instruction, k0, gpr_source
    single_instruction family&_gk, instruction, gpr_dest, k0
ENDM

mask_forms mask_byte, kmovb, BYTE, r8d, r9d
mask_forms mask_word, kmovw, WORD, r8d, r9d
mask_forms mask_dword, kmovd, DWORD, r8d, r9d
mask_forms mask_qword, kmovq, QWORD, r8, r9

PUBLIC zero_upper
zero_upper PROC
    vzeroupper
    ret
zero_upper ENDP

PUBLIC zero_all
zero_all PROC
    vzeroall
    ret
zero_all ENDP

single_instruction vex_narrow_write, vmovdqa, ymm4, ymm5
single_instruction legacy_narrow_write, movdqa, xmm4, xmm5
single_instruction same_register, vcvtudq2pd, zmm19{k3}, ymm19

; MASM omits the redundant register encoding. Intel documents that the
; embedded rounding control is ignored for this exact conversion.
encoded_instruction exact_ignores_rounding, 062h, 081h, 07Eh, 01Bh, 07Ah, 0DEh

END
