.code

; Input: left vector at 0, right vector at 33, destination seed at 80,
; and MXCSR at 112. Output: 32 result bytes, MXCSR, three arithmetic flags,
; and the host MXCSR before and after the calculation.
packed_compute MACRO symbol, instruction, destination, left, right, mem_type, unary, from_memory
PUBLIC symbol
symbol PROC
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+112]
    cmp ecx, ecx
    IF unary EQ 0
        vmovdqu ymm0, YMMWORD PTR [rdx]
    ENDIF
    vmovdqu ymm2, YMMWORD PTR [rdx+80]
    IF from_memory
        IF unary
            instruction destination, mem_type PTR [rdx+33]
        ELSE
            instruction destination, left, mem_type PTR [rdx+33]
        ENDIF
    ELSE
        vmovdqu ymm1, YMMWORD PTR [rdx+33]
        IF unary
            instruction destination, right
        ELSE
            instruction destination, left, right
        ENDIF
    ENDIF
    vmovdqu YMMWORD PTR [rcx], ymm2
    vstmxcsr DWORD PTR [rcx+32]
    sete BYTE PTR [rcx+36]
    setb BYTE PTR [rcx+37]
    setp BYTE PTR [rcx+38]
    vldmxcsr DWORD PTR [rcx+40]
    vstmxcsr DWORD PTR [rcx+44]
    vzeroupper
    ret
symbol ENDP
ENDM

forms MACRO instruction, unary
    packed_compute instruction&128_reg, instruction, xmm2, xmm0, xmm1, XMMWORD, unary, 0
    packed_compute instruction&128_mem, instruction, xmm2, xmm0, xmm1, XMMWORD, unary, 1
    packed_compute instruction&256_reg, instruction, ymm2, ymm0, ymm1, YMMWORD, unary, 0
    packed_compute instruction&256_mem, instruction, ymm2, ymm0, ymm1, YMMWORD, unary, 1
ENDM

forms vaddps, 0
forms vaddpd, 0
forms vsubps, 0
forms vsubpd, 0
forms vmulps, 0
forms vmulpd, 0
forms vdivps, 0
forms vdivpd, 0
forms vminps, 0
forms vminpd, 0
forms vmaxps, 0
forms vmaxpd, 0
forms vsqrtps, 1
forms vsqrtpd, 1

END
