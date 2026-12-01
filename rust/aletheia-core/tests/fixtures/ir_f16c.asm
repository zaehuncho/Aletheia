.code

; Packet: old destination at 0, conversion source at 65, MXCSR at 112.
; Result: YMM0, MXCSR, ZF/CF/PF, saved/restored MXCSR, then memory canaries.
start_f16 MACRO
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+112]
    cmp ecx, ecx
    vmovdqu ymm0, YMMWORD PTR [rdx]
ENDM

finish_f16 MACRO
    vmovdqu YMMWORD PTR [rcx], ymm0
    vstmxcsr DWORD PTR [rcx+32]
    sete BYTE PTR [rcx+36]
    setb BYTE PTR [rcx+37]
    setp BYTE PTR [rcx+38]
    vldmxcsr DWORD PTR [rcx+40]
    vstmxcsr DWORD PTR [rcx+44]
    vzeroupper
    ret
ENDM

widen_f16 MACRO symbol, dest, mem_type, from_memory
PUBLIC symbol
symbol PROC
    start_f16
    IF from_memory
        vcvtph2ps dest, mem_type PTR [rdx+65]
    ELSE
        vmovdqu ymm2, YMMWORD PTR [rdx+65]
        vcvtph2ps dest, xmm2
    ENDIF
    finish_f16
symbol ENDP
ENDM

narrow_f16 MACRO symbol, source, mem_type, control, to_memory
PUBLIC symbol
symbol PROC
    start_f16
    vmovdqu ymm2, YMMWORD PTR [rdx+65]
    IF to_memory
        vcvtps2ph mem_type PTR [rcx+49], source, control
    ELSE
        vcvtps2ph xmm0, source, control
    ENDIF
    finish_f16
symbol ENDP
ENDM

widen_f16 vcvtph2ps128_reg, xmm0, QWORD, 0
widen_f16 vcvtph2ps128_mem, xmm0, QWORD, 1
widen_f16 vcvtph2ps256_reg, ymm0, XMMWORD, 0
widen_f16 vcvtph2ps256_mem, ymm0, XMMWORD, 1

FOR control, <0,1,2,3,4,5,6,7>
    narrow_f16 vcvtps2ph128_i&control&_reg, xmm2, QWORD, control, 0
    narrow_f16 vcvtps2ph128_i&control&_mem, xmm2, QWORD, control, 1
    narrow_f16 vcvtps2ph256_i&control&_reg, ymm2, XMMWORD, control, 0
    narrow_f16 vcvtps2ph256_i&control&_mem, ymm2, XMMWORD, control, 1
ENDM

END
